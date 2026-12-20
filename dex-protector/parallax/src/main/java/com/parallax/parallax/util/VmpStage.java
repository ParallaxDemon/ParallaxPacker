package com.parallax.parallax.util;

import com.android.tools.smali.dexlib2.DexFileFactory;
import com.android.tools.smali.dexlib2.Opcodes;
import com.android.tools.smali.dexlib2.dexbacked.DexBackedDexFile;
import com.android.tools.smali.dexlib2.iface.Method;
import com.parallax.parallax.config.Const;

import java.io.BufferedReader;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import java.util.stream.Stream;

/**
 * Optional, separate VM conversion pass. The VM converter is supplied by the
 * operator; the shell never claims to virtualize methods it only extracts.
 */
public final class VmpStage {
    private VmpStage() { }
    private static Path temporaryWorkspace;

    public static void cleanup() {
        Path workspace = temporaryWorkspace;
        temporaryWorkspace = null;
        if (workspace == null) {
            return;
        }
        try (Stream<Path> paths = Files.walk(workspace)) {
            paths.sorted(Comparator.reverseOrder()).forEach(path -> {
                try {
                    Files.deleteIfExists(path);
                } catch (IOException e) {
                    LogUtils.warn("Could not remove VM temporary file %s: %s", path, e.getMessage());
                }
            });
        } catch (IOException e) {
            LogUtils.warn("Could not clean VM workspace %s: %s", workspace, e.getMessage());
        }
    }

    /**
     * Extract the bundled dex-vm converter and generate its tools/config.json
     * from the ambient SDK / NDK / CMake environment. The native VM is layer 1;
     * the Parallax DEX shell is layer 2; the runtime hardening is layer 3.
     */
    public static File bundledConverter() throws IOException {
        Path dir = Files.createTempDirectory("parallax-vmp-bundled-");
        Path jar = dir.resolve(Const.ASSET_VMP_JAR);
        try (InputStream in = VmpStage.class.getResourceAsStream(
                "/assets/" + Const.ASSET_VMP_JAR)) {
            if (in == null) {
                throw new IOException("Bundled VM converter is missing from parallax.jar");
            }
            Files.copy(in, jar, StandardCopyOption.REPLACE_EXISTING);
        }
        // The converter resolves its config from the jar's own directory
        // (Prefs.CONFIG_PATH = codesource parent + "/config.json"). Writing it
        // into a tools/ subfolder made every run fall back to /opt defaults.
        String cmakeHome = prepareCmakeTools(dir);
        Files.write(dir.resolve("config.json"),
                converterConfig(cmakeHome).getBytes(StandardCharsets.UTF_8));
        LogUtils.info("Bundled VM converter ready: %s", jar);
        return jar.toFile();
    }

    /** The converter expects <cmake_path>/bin/{cmake,ninja}; build that layout. */
    private static String prepareCmakeTools(Path parent) {
        Path root = parent.resolve("cmaketools");
        Path bin = root.resolve("bin");
        try {
            Files.createDirectories(bin);
            linkTool(bin, "cmake", firstNonEmpty(System.getenv("CMAKE_BIN"), detectTool("cmake")));
            linkTool(bin, "ninja", firstNonEmpty(System.getenv("NINJA_BIN"), detectTool("ninja")));
            // The converter appends /bin/ to cmake_path itself.
            return root.toString();
        } catch (IOException e) {
            LogUtils.warn("Could not prepare CMake tools, using ambient path: %s", e.getMessage());
            return firstNonEmpty(System.getenv("CMAKE_HOME"), System.getenv("CMAKE_PATH"),
                    "/opt/android-sdk/cmake/3.18.1");
        }
    }

    private static void linkTool(Path bin, String name, String source) throws IOException {
        Path link = bin.resolve(name);
        if (source == null || Files.exists(link)) {
            return;
        }
        try {
            Files.createSymbolicLink(link, Paths.get(source));
        } catch (Exception e) {
            Files.copy(Paths.get(source), link, StandardCopyOption.REPLACE_EXISTING);
        }
    }

    private static String converterConfig(String cmakeHome) {
        String sdk = firstNonEmpty(System.getenv("ANDROID_HOME"),
                System.getenv("ANDROID_SDK_HOME"), "/opt/android-sdk");
        String ndk = firstNonEmpty(System.getenv("ANDROID_NDK_HOME"), sdk + "/ndk");
        String cmake = firstNonEmpty(System.getenv("CMAKE_PATH"), cmakeHome);
        String arch = System.getProperty("os.arch", "");
        String hostAbi = arch.contains("aarch") || arch.contains("arm64")
                ? "linux-aarch64" : "linux-x86_64";
        // Phones only need ARM shell/VM libraries; x86 would add dead weight.
        return "{\n"
                + "  \"abi\": { \"armeabi-v7a\": true, \"arm64-v8a\": true, "
                + "\"x86\": false, \"x86_64\": false },\n"
                + "  \"environment\": {\n"
                + "    \"sdk_path\": \"" + sdk + "\",\n"
                + "    \"cmake_path\": \"" + cmake + "\",\n"
                + "    \"ndk_path\": \"" + ndk + "\",\n"
                + "    \"ndk_toolchains\": \"/toolchains/llvm/prebuilt/\",\n"
                + "    \"ndk_abi\": \"" + hostAbi + "\",\n"
                + "    \"ndk_strip\": \"/bin/llvm-strip\"\n"
                + "  }\n"
                + "}\n";
    }

    private static String firstNonEmpty(String... values) {
        for (String value : values) {
            if (value != null && !value.trim().isEmpty()) {
                return value.trim();
            }
        }
        return "";
    }

    private static String detectTool(String name) {
        try {
            Process process = new ProcessBuilder("sh", "-c", "command -v " + name)
                    .redirectErrorStream(true).start();
            try (BufferedReader reader = new BufferedReader(
                    new InputStreamReader(process.getInputStream(), StandardCharsets.UTF_8))) {
                String line = reader.readLine();
                if (line != null && !line.trim().isEmpty()) {
                    return line.trim();
                }
            }
            process.waitFor();
        } catch (Exception ignored) {
            // Tool not on PATH; converter will report the missing binary.
        }
        return null;
    }

    public static File convert(File input, File converter, File rules, int minimumCoverage) throws IOException {
        if (minimumCoverage < 0 || minimumCoverage > 100) {
            throw new IOException("VM coverage must be between 0 and 100 percent");
        }
        if (!input.isFile() || !input.getName().endsWith(".apk")) {
            throw new IOException("VMP requires an existing APK input");
        }
        if (!converter.isFile()) {
            throw new IOException("VMP converter JAR not found: " + converter);
        }
        if (rules != null && !rules.isFile()) {
            throw new IOException("VMP rules not found: " + rules);
        }

        Path workspace = Files.createTempDirectory("parallax-vmp-");
        temporaryWorkspace = workspace;
        Path staged = workspace.resolve(input.getName());
        Files.copy(input.toPath(), staged, StandardCopyOption.REPLACE_EXISTING);
        String name = input.getName();
        String stem = name.substring(0, name.length() - ".apk".length());
        Path result = workspace.resolve("build").resolve(stem + "-protect.apk");

        List<String> command = new ArrayList<>();
        command.add(new File(System.getProperty("java.home"), "bin/java").getAbsolutePath());
        command.add("-jar");
        command.add(converter.getAbsolutePath());
        command.add("apk");
        command.add(staged.toAbsolutePath().toString());
        if (rules != null) {
            command.add(rules.getAbsolutePath());
        }

        LogUtils.info("Running VM conversion for %s", name);
        Process process = new ProcessBuilder(command).directory(workspace.toFile()).inheritIO().start();
        int status;
        try {
            status = process.waitFor();
        } catch (InterruptedException e) {
            process.destroyForcibly();
            Thread.currentThread().interrupt();
            throw new IOException("VM conversion interrupted", e);
        }
        if (status != 0 || !Files.isRegularFile(result)) {
            throw new IOException("VM conversion failed (exit=" + status + "); expected " + result);
        }
        try (ZipFile zip = new ZipFile(result.toFile())) {
            if (zip.getEntry("AndroidManifest.xml") == null) {
                throw new IOException("VM converter returned an APK without AndroidManifest.xml");
            }
        }
        Set<String> candidates = methodKeys(staged.toFile(), false, workspace);
        Set<String> converted = methodKeys(result.toFile(), true, workspace);
        converted.retainAll(candidates);
        if (converted.isEmpty()) {
            throw new IOException("VM converter did not convert any original method to native; refusing shell-only output");
        }
        if (converted.size() * 100L < candidates.size() * (long) minimumCoverage) {
            throw new IOException("VM method coverage " + converted.size() + "/" + candidates.size()
                    + " is below the required " + minimumCoverage + "%");
        }
        LogUtils.info("VM conversion verified: %d of %d candidate methods (%.1f%%)",
                converted.size(), candidates.size(), 100.0 * converted.size() / candidates.size());
        LogUtils.info("VM conversion output: %s", result);
        return result.toFile();
    }

    private static Set<String> methodKeys(File apk, boolean nativeMethods, Path workspace) throws IOException {
        Set<String> keys = new HashSet<>();
        int dexCount = 0;
        try (ZipFile zip = new ZipFile(apk)) {
            for (java.util.Enumeration<? extends ZipEntry> entries = zip.entries(); entries.hasMoreElements();) {
                ZipEntry entry = entries.nextElement();
                if (!entry.getName().matches("classes(\\d*)\\.dex")) {
                    continue;
                }
                dexCount++;
                Path temporaryDex = Files.createTempFile(workspace, "verify-", ".dex");
                try {
                    try (java.io.InputStream data = zip.getInputStream(entry)) {
                        Files.copy(data, temporaryDex, StandardCopyOption.REPLACE_EXISTING);
                    }
                    DexBackedDexFile dex = DexFileFactory.loadDexFile(temporaryDex.toFile(), Opcodes.getDefault());
                    for (com.android.tools.smali.dexlib2.iface.ClassDef clazz : dex.getClasses()) {
                        for (Method method : clazz.getMethods()) {
                            if ("<init>".equals(method.getName()) || "<clinit>".equals(method.getName())) {
                                continue;
                            }
                            boolean selected = nativeMethods
                                    ? (method.getAccessFlags() & 0x100) != 0 && method.getImplementation() == null
                                    : method.getImplementation() != null;
                            if (selected) {
                                StringBuilder key = new StringBuilder(clazz.getType())
                                        .append("->").append(method.getName()).append('(');
                                for (CharSequence parameter : method.getParameterTypes()) {
                                    key.append(parameter);
                                }
                                keys.add(key.append(')').append(method.getReturnType()).toString());
                            }
                        }
                    }
                } finally {
                    Files.deleteIfExists(temporaryDex);
                }
            }
        } catch (RuntimeException e) {
            throw new IOException("Cannot verify converted DEX methods in " + apk, e);
        }
        if (dexCount == 0) {
            throw new IOException("No classes*.dex found for VM verification in " + apk);
        }
        return keys;
    }
}
