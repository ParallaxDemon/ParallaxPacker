//
// Parallax advanced runtime hardening.
//
// Layers added on top of the original shell guards:
//   anti-debug  : PTRACE_TRACEME self-check, JDWP thread scan, hardening tamper check
//   anti-analysis: extended Frida maps/thread/port/loaded-object scan, hook framework
//                  and emulator marker sweep
//   anti-dump   : seccomp filter for process_vm_readv/writev + ptrace, fd/mem scan,
//                  PR_SET_DUMPABLE / RLIMIT_CORE integrity verification
//
// All sensitive strings go through AY_OBFUSCATE and every entry point is gated by
// risk_check_flags (1 = disabled), so a build can still opt out per layer.

#include "parallax_risk.h"
#include "parallax_util.h"
#include "parallax.h"

#include <android/api-level.h>
#include <dirent.h>
#include <errno.h>
#include <link.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/system_properties.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

// NDK headers expose these on current API levels; keep per-ABI fallbacks for
// older NDK sysroot headers so the filter still targets the right syscall.
#ifndef __NR_process_vm_readv
#if defined(__aarch64__)
#define __NR_process_vm_readv 270
#define __NR_process_vm_writev 271
#else
#define __NR_process_vm_readv 376
#define __NR_process_vm_writev 377
#endif
#endif
#ifndef __NR_process_vm_writev
#define __NR_process_vm_writev (__NR_process_vm_readv + 1)
#endif

extern ShellConfig g_shell_config;

#if defined(__aarch64__)
#define PARALLAX_AUDIT_ARCH AUDIT_ARCH_AARCH64
#else
#define PARALLAX_AUDIT_ARCH AUDIT_ARCH_ARM
#endif

namespace {

// Read at most cap bytes from a small proc file. Never allocates on the heap
// beyond a fixed stack buffer: these calls also run on the risk thread.
bool readSmallFile(const char *path, char *out, size_t cap) {
    if (path == nullptr || out == nullptr || cap < 2) {
        return false;
    }
    FILE *fp = fopen(path, "r");
    if (fp == nullptr) {
        return false;
    }
    size_t nread = fread(out, 1, cap - 1, fp);
    fclose(fp);
    out[nread] = '\0';
    return nread > 0;
}

bool procNetHasListeningPort(const char *path, const char *hexPort) {
    FILE *fp = fopen(path, "r");
    if (fp == nullptr) {
        return false;
    }

    char line[512] = {0};
    bool listening = false;
    while (fgets(line, sizeof(line), fp) != nullptr) {
        char local_addr[80] = {0};
        char state[16] = {0};
        // sl  local_address  rem_address  st  tx_queue:rx_queue ...
        if (sscanf(line, "%*d %79s %*s %15s", local_addr, state) != 2) {
            continue;
        }
        if (strcmp(state, AY_OBFUSCATE("0A")) != 0) {
            continue;
        }
        const char *colon = strrchr(local_addr, ':');
        if (colon != nullptr
            && parallax_strncasecmp(colon + 1, hexPort, strlen(hexPort)) == 0) {
            listening = true;
            break;
        }
    }
    fclose(fp);
    return listening;
}

static int g_fridaObjectCount = 0;

int inspectLoadedObject(struct dl_phdr_info *info, size_t, void *) {
    if (info == nullptr || info->dlpi_name == nullptr) {
        return 0;
    }
    const char *name = info->dlpi_name;
    if (parallax_strstr(name, AY_OBFUSCATE("frida")) != nullptr
        || parallax_strstr(name, AY_OBFUSCATE("linjector")) != nullptr
        || parallax_strstr(name, AY_OBFUSCATE("gum-js")) != nullptr) {
        g_fridaObjectCount++;
    }
    return 0;
}

bool propertyMatches(const char *key, const char *needle) {
    char value[PROP_VALUE_MAX] = {0};
    if (__system_property_get(key, value) <= 0) {
        return false;
    }
    return parallax_strstr(value, needle) != nullptr;
}

// Secondary confirmation for a failed PTRACE_TRACEME: some kernels refuse
// TRACEME for reasons unrelated to debugging once the process is non-dumpable.
// Only a real tracer pid turns that failure into a hard signal.
int readTracerPid() {
    char status[2048] = {0};
    if (!readSmallFile(AY_OBFUSCATE("/proc/self/status"), status, sizeof(status))) {
        return 0;
    }
    const char *key = AY_OBFUSCATE("TracerPid:");
    const char *pos = parallax_strstr(status, key);
    if (pos == nullptr) {
        return 0;
    }
    int tracer_pid = 0;
    (void) sscanf(pos + strlen(key), "%d", &tracer_pid);
    return tracer_pid;
}

// A dump tool (or an injected module) that opens /proc/<pid>/mem from inside
// this process leaves a very distinctive fd symlink. Normal app code never
// needs it - the shell uses process_vm_readv with our own pid instead.
bool hasMemFd() {
    const char *fd_dir = AY_OBFUSCATE("/proc/self/fd");
    DIR *dir = opendir(fd_dir);
    if (dir == nullptr) {
        return false;
    }

    bool found = false;
    struct dirent *entry = nullptr;
    while ((entry = readdir(dir)) != nullptr) {
        if (entry->d_name[0] < '0' || entry->d_name[0] > '9') {
            continue;
        }
        char link_path[128] = {0};
        char target[256] = {0};
        snprintf(link_path, sizeof(link_path), "%s/%s", fd_dir, entry->d_name);
        ssize_t nread = readlink(link_path, target, sizeof(target) - 1);
        if (nread <= 0) {
            continue;
        }
        target[nread] = '\0';

        const char *mem_suffix = AY_OBFUSCATE("/mem");
        size_t len = strlen(target);
        if (len >= strlen(mem_suffix)
            && strcmp(target + len - strlen(mem_suffix), mem_suffix) == 0
            && parallax_strstr(target, AY_OBFUSCATE("/proc/")) != nullptr) {
            DLOGW("anti-dump: suspicious mem fd %s -> %s", link_path, target);
            found = true;
            break;
        }
    }
    closedir(dir);
    return found;
}

} // namespace

// Install a process-local syscall filter. This does NOT stop an external
// ptrace attach (PR_SET_DUMPABLE already does that); it stops injected code
// running inside this process from reading/writing our address space with
// process_vm_readv/process_vm_writev and from re-enabling tracing via ptrace.
// process_vm_readv targeting ourselves stays allowed because the shell uses it
// in isMemReadable(). Unsupported kernels are logged and skipped.
PARALLAX_ENCRYPT NO_INLINE void advancedInstallAntiDumpFilter() {
    const uint32_t self_pid = static_cast<uint32_t>(getpid());
    const uint32_t deny = static_cast<uint32_t>(SECCOMP_RET_ERRNO
                                               | (EPERM & SECCOMP_RET_DATA));

    /*
     * Index map (jump offsets are relative to the *next* instruction):
     *  0  ld arch
     *  1  jeq target arch -> 3        (else 2)
     *  2  ret ALLOW
     *  3  ld nr
     *  4  jeq ptrace            -> 5  (else 9)
     *  5    ld args[0]
     *  6    jeq PTRACE_TRACEME  -> 7  (else 8)
     *  7    ret ALLOW
     *  8    ret EPERM
     *  9  ld nr
     * 10  jeq process_vm_readv  -> 11 (else 15)
     * 11    ld args[0]  (target pid)
     * 12    jeq self_pid        -> 13 (else 14)
     * 13    ret ALLOW
     * 14    ret EPERM
     * 15  ld nr
     * 16  jeq process_vm_writev -> 17 (else 18)
     * 17    ret EPERM
     * 18  ret ALLOW
     */
    struct sock_filter program[] = {
            BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, PARALLAX_AUDIT_ARCH, 1, 0),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
            BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),

            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_ptrace, 0, 4),
            BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0])),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0u, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
            BPF_STMT(BPF_RET | BPF_K, deny),

            BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_process_vm_readv, 0, 4),
            BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0])),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, self_pid, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
            BPF_STMT(BPF_RET | BPF_K, deny),

            BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_process_vm_writev, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, deny),

            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };

    struct sock_fprog filter_prog = {};
    filter_prog.len = static_cast<unsigned short>(ARRAY_LENGTH(program));
    filter_prog.filter = program;

    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
        DLOGW("anti-dump: PR_SET_NO_NEW_PRIVS unavailable, skip seccomp");
        return;
    }
    if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &filter_prog) != 0) {
        DLOGW("anti-dump: seccomp filter unavailable (errno=%d), skip", errno);
    } else {
        DLOGD("anti-dump: seccomp filter installed (%u instructions)", filter_prog.len);
    }
}

PARALLAX_ENCRYPT NO_INLINE void advancedApplyDumpHardening() {
    (void) prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
    struct rlimit core_limit = {0, 0};
    (void) setrlimit(RLIMIT_CORE, &core_limit);
}

// Called from JNI_OnLoad after the config has been decrypted, so all opt-out
// flags are already known. Keeps the earliest possible TRACEME check.
PARALLAX_ENCRYPT void advancedEarlyInit() {
    advancedApplyDumpHardening();

    if ((g_shell_config.risk_check_flags & FLAG_DISABLE_PTRACE_GUARD) == 0) {
        errno = 0;
        if (ptrace(PTRACE_TRACEME, 0, nullptr, nullptr) == -1 && errno == EPERM) {
            if (readTracerPid() != 0) {
                DLOGE("anti-debug: PTRACE_TRACEME refused and TracerPid is set");
                parallax_report_risk("ptrace guard");
            }
            DLOGW("anti-debug: PTRACE_TRACEME refused without tracer, continue");
        }
    }

    if ((g_shell_config.risk_check_flags & FLAG_DISABLE_ANTI_DUMP) == 0) {
        advancedInstallAntiDumpFilter();
    }
}

PARALLAX_ENCRYPT void advancedDetectFridaExtended() {
    // AY_OBFUSCATE yields a non-trivial wrapper. Variadic calls need a real
    // const char* after implicit decryption, so materialize each marker first.
    const char *agent = AY_OBFUSCATE("frida-agent");
    const char *gadget = AY_OBFUSCATE("frida-gadget");
    const char *libgum = AY_OBFUSCATE("libgum");
    const char *injector = AY_OBFUSCATE("linjector");
    const char *server = AY_OBFUSCATE("frida-server");
    const char *gum_loop = AY_OBFUSCATE("gum-js-loop");
    if (find_in_maps(6, agent, gadget, libgum, injector, server, gum_loop) > 0) {
        DLOGE("anti-analysis: Frida mapping detected");
        parallax_report_risk("frida mapping");
    }

    const char *pool = AY_OBFUSCATE("pool-frida");
    const char *gmain = AY_OBFUSCATE("gmain");
    const char *gdbus = AY_OBFUSCATE("gdbus");
    const char *gum_dot = AY_OBFUSCATE("gum.js.loop");
    int thread_hits = find_in_threads_list(7,
                                           pool, gmain, gdbus, gum_loop,
                                           server, gum_dot, injector);
    if (thread_hits >= 2) {
        DLOGE("anti-analysis: Frida worker threads detected (%d)", thread_hits);
        parallax_report_risk("frida threads");
    }

    // frida-server listens on TCP 27042 (0x6982) by default, 27043 (0x6983)
    // is the alternate port used by some gadget builds.
    if (procNetHasListeningPort(AY_OBFUSCATE("/proc/net/tcp"), AY_OBFUSCATE("6982"))
        || procNetHasListeningPort(AY_OBFUSCATE("/proc/net/tcp6"), AY_OBFUSCATE("6982"))
        || procNetHasListeningPort(AY_OBFUSCATE("/proc/net/tcp"), AY_OBFUSCATE("6983"))) {
        DLOGE("anti-analysis: Frida listening port detected");
        parallax_report_risk("frida port");
    }

    // dl_iterate_phdr sees the real loader list even when /proc/self/maps has
    // been tampered with by a hook framework.
    g_fridaObjectCount = 0;
    dl_iterate_phdr(inspectLoadedObject, nullptr);
    if (g_fridaObjectCount > 0) {
        DLOGE("anti-analysis: Frida object in loader list (%d)", g_fridaObjectCount);
        parallax_report_risk("frida loader object");
    }
}

PARALLAX_ENCRYPT void advancedDetectHookFrameworksExtended() {
    // Well-known Java hook runtimes: a single mapping is enough.
    const char *xposed = AY_OBFUSCATE("xposed");
    const char *lsposed = AY_OBFUSCATE("lsposed");
    const char *edxp = AY_OBFUSCATE("edxp");
    const char *lsplant = AY_OBFUSCATE("lsplant");
    const char *sandhook = AY_OBFUSCATE("sandhook");
    const char *yahfa = AY_OBFUSCATE("yahfa");
    if (find_in_maps(6, xposed, lsposed, edxp, lsplant, sandhook, yahfa) > 0) {
        DLOGE("anti-analysis: hook framework mapping detected");
        parallax_report_risk("hook framework");
    }

    // Generic inline-hook engines need two independent markers: some target
    // apps legitimately ship one of these libraries.
    const char *substrate = AY_OBFUSCATE("substrate");
    const char *shadowhook = AY_OBFUSCATE("shadowhook");
    const char *virtr = AY_OBFUSCATE("virtr");
    const char *epic = AY_OBFUSCATE("epic");
    if (find_in_maps(4, substrate, shadowhook, virtr, epic) >= 2) {
        DLOGE("anti-analysis: multiple inline-hook engines detected");
        parallax_report_risk("inline hook engines");
    }
}

PARALLAX_ENCRYPT void advancedDetectEmulatorExtended() {
    if (propertyMatches(AY_OBFUSCATE("ro.kernel.qemu"), AY_OBFUSCATE("1"))
        || propertyMatches(AY_OBFUSCATE("ro.hardware"), AY_OBFUSCATE("goldfish"))
        || propertyMatches(AY_OBFUSCATE("ro.hardware"), AY_OBFUSCATE("ranchu"))) {
        DLOGE("anti-analysis: emulator property detected");
        parallax_report_risk("emulator property");
    }

    const char *emulator_nodes[] = {
            AY_OBFUSCATE("/dev/qemu_pipe"),
            AY_OBFUSCATE("/dev/goldfish_pipe"),
            AY_OBFUSCATE("/system/bin/qemu-props"),
            AY_OBFUSCATE("/dev/vboxguest"),
            AY_OBFUSCATE("/dev/vboxsf"),
    };
    for (size_t i = 0; i < ARRAY_LENGTH(emulator_nodes); i++) {
        if (access(emulator_nodes[i], F_OK) == 0) {
            DLOGE("anti-analysis: emulator node detected: %s", emulator_nodes[i]);
            parallax_report_risk("emulator node");
        }
    }
}

PARALLAX_ENCRYPT void advancedDetectJdwp() {
    // A release app has no JDWP thread. Its presence means an debugger or a
    // debuggable build is attached even if TracerPid was temporarily hidden.
    const char *jdwp_lower = AY_OBFUSCATE("jdwp");
    const char *jdwp_upper = AY_OBFUSCATE("JDWP");
    if (find_in_threads_list(2, jdwp_lower, jdwp_upper) > 0) {
        DLOGE("anti-debug: JDWP thread detected");
        parallax_report_risk("jdwp thread");
    }
}

PARALLAX_ENCRYPT void advancedVerifyDumpHardening() {
    const int dumpable = prctl(PR_GET_DUMPABLE);
    if (dumpable != 0) {
        DLOGE("anti-dump: dumpable flag was re-enabled (%d)", dumpable);
        parallax_report_risk("dumpable tamper");
    }

    struct rlimit core_limit = {};
    if (getrlimit(RLIMIT_CORE, &core_limit) == 0
        && (core_limit.rlim_cur != 0 || core_limit.rlim_max != 0)) {
        DLOGE("anti-dump: core limit was re-enabled");
        parallax_report_risk("core limit tamper");
    }

    if (hasMemFd()) {
        DLOGE("anti-dump: process memory fd detected");
        parallax_report_risk("mem fd");
    }
}

PARALLAX_ENCRYPT void advancedRiskSweep() {
    const uint32_t flags = g_shell_config.risk_check_flags;

    if ((flags & FLAG_DISABLE_ANTI_DEBUG) == 0) {
        advancedDetectJdwp();
    }
    if ((flags & FLAG_DISABLE_ANTI_ANALYSIS) == 0) {
        advancedDetectFridaExtended();
        advancedDetectHookFrameworksExtended();
        advancedDetectEmulatorExtended();
    }
    if ((flags & FLAG_DISABLE_ANTI_DUMP) == 0) {
        advancedVerifyDumpHardening();
    }
}

int parallax_random_interval() {
    static unsigned int state = 0;
    if (state == 0) {
        state = static_cast<unsigned int>(getpid() ^ reinterpret_cast<uintptr_t>(&state));
    }
    state = state * 1103515245u + 12345u;
    return 4 + static_cast<int>((state >> 16) % 7u); // 4..10 seconds
}
