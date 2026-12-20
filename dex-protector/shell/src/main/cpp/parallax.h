//
// Created by parallax
//

#ifndef PARALLAX_PARALLAX_H
#define PARALLAX_PARALLAX_H

#include <jni.h>
#include <string>
#include <inttypes.h>
#include <map>
#include <unordered_map>
#include <vector>
#include <dlfcn.h>
#include <elf.h>
#include <unistd.h>
#include <pthread.h>
#include <android/asset_manager.h>
#include <android/asset_manager_jni.h>
#include <random>

#include "parallax_jni.h"
#include "parallax_util.h"
#include "parallax_risk.h"
#include "common/parallax_log.h"
#include "common/parallax_macro.h"
#include "common/obfuscate.h"
#include "rc4/rc4.h"
#include "parallax_hook.h"
#include "dex/MultiDexCode.h"
#include "dex/CodeItem.h"

#include "reflect/dalvik_system_BaseDexClassLoader.h"
#include "reflect/dalvik_system_DexPathList.h"
#include "reflect/java_util_ArrayList.h"
#include "reflect/java_io_File.h"
#include "reflect/android_app_Application.h"
#include "reflect/android_app_LoadedApk.h"

using namespace parallax;


// Risk check flags: one int, each bit is a switch (1 = disable)
#define FLAG_DISABLE_FRIDA_DETECT   (1u << 0)
#define FLAG_DISABLE_CRC_DETECT     (1u << 1)
#define FLAG_DISABLE_ANTI_DEBUG     (1u << 2)
#define FLAG_DISABLE_ANTI_ANALYSIS  (1u << 3)
#define FLAG_DISABLE_ANTI_DUMP      (1u << 4)
#define FLAG_DISABLE_PTRACE_GUARD   (1u << 5)
// When set, any heuristic risk signal kills the process. Default: warn only,
// so a different device's libc/OEM quirks cannot break normal apps.
#define FLAG_STRICT_CHECKS          (1u << 6)

// Convenience mask used by --disable-all-hardening.
#define FLAG_DISABLE_ALL_HARDENING (FLAG_DISABLE_FRIDA_DETECT \
                                    | FLAG_DISABLE_CRC_DETECT \
                                    | FLAG_DISABLE_ANTI_DEBUG \
                                    | FLAG_DISABLE_ANTI_ANALYSIS \
                                    | FLAG_DISABLE_ANTI_DUMP \
                                    | FLAG_DISABLE_PTRACE_GUARD)

struct ShellConfig {
    std::string application_name;
    std::string application_component_factory;
    std::string jni_class_name;
    std::string app_sign_sha256;
    std::string dex_sign;
    uint32_t insns_xor_key = 0;
    uint32_t risk_check_flags = 0;
    // ParallaxPacker cross-layer chain: base64 of the 152-byte PXCB block.
    // Populated from the encrypted PAR1 config at JNI_OnLoad.
    std::string chain_token;
};

void callRealApplicationOnCreate(JNIEnv *env, jclass, jstring realApplicationClassName);

INIT_ARRAY_SECTION void init_parallax();
void init_app(JNIEnv* env,jclass __unused);
void readCodeItem(uint8_t *data,size_t data_len);
jstring readAppComponentFactory(JNIEnv *env,jclass __unused);
jstring readApplicationName(JNIEnv *env, jclass __unused);
jobjectArray makePathElements(JNIEnv* env,const char *pathChs);
void combineDexElement(JNIEnv* env, jclass __unused, jobject targetClassLoader, const char* pathChs);
void combineDexElements(JNIEnv* env, jclass __unused klass, jobject targetClassLoader);
void removeDexElements(JNIEnv* env,jclass __unused,jobject classLoader,jstring elementName);
jobject replaceApplication(JNIEnv *env, jclass __unused, jstring originApplication);
void replaceApplicationOnActivityThread(JNIEnv *env,jclass __unused, jobject realApplication);
jobject replaceApplicationOnLoadedApk(JNIEnv *env, jclass __unused, jstring realApplicationClassName);

void veritySignature(JNIEnv *env);

void clinit(__unused JNIEnv *env, __unused jclass);

#endif //PARALLAX_PARALLAX_H
