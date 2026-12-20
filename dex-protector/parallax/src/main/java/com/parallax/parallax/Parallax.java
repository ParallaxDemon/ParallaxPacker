package com.parallax.parallax;

import com.android.dx.command.dexer.Main;
import com.parallax.parallax.builder.Aab;
import com.parallax.parallax.builder.AndroidPackage;
import com.parallax.parallax.builder.Apk;
import com.parallax.parallax.config.Const;
import com.parallax.parallax.util.*;

import org.apache.commons.cli.CommandLine;
import org.apache.commons.cli.CommandLineParser;
import org.apache.commons.cli.DefaultParser;
import org.apache.commons.cli.HelpFormatter;
import org.apache.commons.cli.Option;
import org.apache.commons.cli.Options;
import org.apache.commons.cli.ParseException;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.List;
import java.util.jar.Manifest;

public class Parallax {

    private static final String MANIFEST_BUILD_KEY_ATTR = "Parallax-Build-Key";

    public static void main(String[] args) {
        int exitStatus = 0;
        try {
            AndroidPackage androidPackage = parseOptions(args);
            if(androidPackage != null) {
                androidPackage.protect();
            }
        } catch (Exception e){
            e.printStackTrace();
            exitStatus = 1;
        } finally {
            VmpStage.cleanup();
        }
        if (exitStatus != 0) {
            System.exit(exitStatus);
        }
    }

    private static void usage(Options options, String msg) {
        System.err.println("Error: " + msg);
        HelpFormatter helpFormatter = new HelpFormatter();
        helpFormatter.printHelp("java -jar parallax.jar [option] -f <package_file>",options);
    }

    private static void printVersion() {
        System.out.println(getVersion());
    }

    public static String getVersion() {
        Package pkg = Parallax.class.getPackage();
        String version = (pkg != null) ? pkg.getImplementationVersion() : null;
        if (version == null) {
            version = "unknown";
        }
        return version;
    }

    public static String getBuildKey() {
        // Prefer the key written next to shell SO artifacts so encrypt side
        // always matches the native binary being packaged.
        String executablePath = FileUtils.getExecutablePath();
        if (executablePath != null && !executablePath.isEmpty()) {
            File keyFile = new File(executablePath,
                    "shell-files" + File.separator + Const.KEY_BUILD_KEY_FILE_NAME);
            if (keyFile.isFile()) {
                try {
                    String value = Files.readString(keyFile.toPath(), StandardCharsets.UTF_8).trim();
                    if (!value.isEmpty()) {
                        return value;
                    }
                } catch (IOException ignored) {
                    // fall through to jar manifest
                }
            }
        }

        try {
            ClassLoader classLoader = Parallax.class.getClassLoader();
            if (classLoader == null) {
                return null;
            }
            Enumeration<URL> resources = classLoader.getResources("META-INF/MANIFEST.MF");
            while (resources.hasMoreElements()) {
                try (InputStream is = resources.nextElement().openStream()) {
                    String value = new Manifest(is).getMainAttributes().getValue(MANIFEST_BUILD_KEY_ATTR);
                    if (value != null && !value.isEmpty()) {
                        return value;
                    }
                }
            }
        } catch (IOException ignored) {
            // fall through
        }
        return null;
    }

    private static AndroidPackage parseOptions(String[] args) throws IOException {
        Options options = new Options();
        options.addOption(new Option(Const.OPTION_VERSION, Const.OPTION_VERSION_LONG, false, "Show program's version number."));
        options.addOption(new Option(Const.OPTION_NO_SIGN_PACKAGE, Const.OPTION_NO_SIGN_PACKAGE_LONG, false, "Do not sign package."));
        options.addOption(new Option(null, Const.OPTION_DUMP_CODE_LONG, false, "Dump the code item of DEX and save it to .json files."));
        options.addOption(new Option(null, Const.OPTION_OPEN_NOISY_LOG_LONG, false, "Open noisy log."));
        options.addOption(new Option(Const.OPTION_INPUT_FILE, Const.OPTION_INPUT_FILE_LONG, true, "Need to protect android package(*.apk, *.aab) file."));
        options.addOption(new Option(null, Const.OPTION_DEBUGGABLE_LONG, false, "Make package debuggable."));
        options.addOption(new Option(null, Const.OPTION_DISABLE_APP_COMPONENT_FACTORY_LONG, false, "Disable app component factory(just use for debug)."));
        options.addOption(new Option(Const.OPTION_OUTPUT_PATH, Const.OPTION_OUTPUT_PATH_LONG, true, "Output directory for protected package."));
        options.addOption(new Option(Const.OPTION_DO_NOT_PROTECT_CLASSES_RULES, Const.OPTION_DO_NOT_PROTECT_CLASSES_RULES_LONG, true, "Rules file for class names that will not be protected.\n"));
        options.addOption(new Option(Const.OPTION_KEEP_CLASSES, Const.OPTION_KEEP_CLASSES_LONG, false, "Keeping some classes in the package can improve the app's startup speed to a certain extent, but it is not supported by some application packages.\n"));
        options.addOption(new Option(Const.OPTION_SMALLER, Const.OPTION_SMALLER_LONG, false, "Trade some of the app's performance for a smaller app size.\n"));
        options.addOption(new Option(Const.OPTION_PROTECT_CONFIG, Const.OPTION_PROTECT_CONFIG_LONG, true, "Protect config file.\n"));
        options.addOption(new Option(Const.OPTION_EXCLUDE_ABI, Const.OPTION_EXCLUDE_ABI_LONG, true, "Exclude specific ABIs (comma separated, e.g. x86,x86_64). \n"
                + "Supported ABIs:\n"
                + "- arm       (armeabi-v7a)\n"
                + "- arm64     (arm64-v8a)\n"
                + "- x86\n"
                + "- x86_64"));
        options.addOption(new Option(Const.OPTION_VERIFY_SIGN, Const.OPTION_VERIFY_SIGN_LONG, false, "Enable runtime app signature verification. The certificate SHA-256 is computed automatically from the signing keystore.\n"));
        options.addOption(new Option(null, "vmp-jar", true, "Run the provided nmmp-compatible VM converter JAR before shell protection (APK only)."));
        options.addOption(new Option(null, Const.OPTION_DISABLE_FRIDA_DETECT_LONG, false, "Disable runtime Frida detection.\n"));
        options.addOption(new Option(null, Const.OPTION_DISABLE_CRC_DETECT_LONG, false, "Disable runtime libc .text CRC detection.\n"));
        options.addOption(new Option(null, Const.OPTION_DISABLE_ANTI_DEBUG_LONG, false, "Disable runtime anti-debug.\n"));
        options.addOption(new Option(null, Const.OPTION_DISABLE_ANTI_ANALYSIS_LONG, false, "Disable extended anti-analysis (hook frameworks, emulator, Frida ports).\n"));
        options.addOption(new Option(null, Const.OPTION_DISABLE_ANTI_DUMP_LONG, false, "Disable extended anti-dump (seccomp, dumpable/core integrity, mem fd).\n"));
        options.addOption(new Option(null, Const.OPTION_DISABLE_PTRACE_GUARD_LONG, false, "Disable the PTRACE_TRACEME self-check.\n"));
        options.addOption(new Option(null, Const.OPTION_DISABLE_ALL_HARDENING_LONG, false, "Disable every runtime hardening layer at once.\n"));
        options.addOption(new Option(null, Const.OPTION_VMP_LONG, false, "Run the bundled dex-vm converter before shell protection (multi-layer VMP).\n"));
        options.addOption(new Option(null, Const.OPTION_VMP_STRICT_LONG, false, "Fail if the VMP layer cannot convert any method (default: fall back to shell-only).\n"));
        options.addOption(new Option(null, Const.OPTION_VMP_RULES_LONG, true, "Optional rules file for VMP method conversion."));
        options.addOption(new Option(null, Const.OPTION_VMP_MIN_COVERAGE_LONG, true, "Minimum VMP method coverage percentage (requires --vmp)."));
        options.addOption(new Option(null, Const.OPTION_INCLUDE_ALL_ABI_LONG, false, "Include x86/x86_64 shell libraries (default: arm + arm64 only, smaller output).\n"));
        options.addOption(new Option(null, Const.OPTION_NO_COMPRESS_DEX_LONG, false, "Store internal DEX entries uncompressed (default: deflate, smaller output).\n"));
        options.addOption(new Option(null, Const.OPTION_STRICT_CHECKS_LONG, false, "Kill the process on any heuristic risk signal (default: warn only, safer across devices).\n"));
        options.addOption(new Option(null, Const.OPTION_HOLLOW_METHODS_LONG, false, "Hollow DEX method bodies (opt-in; default keeps code intact to avoid VerifyError).\n"));

        CommandLineParser commandLineParser = new DefaultParser();
        try {
            CommandLine commandLine = commandLineParser.parse(options, args);

            if(commandLine.hasOption(Const.OPTION_VERSION)) {
                printVersion();
                return null;
            }

            if(!commandLine.hasOption(Const.OPTION_INPUT_FILE)) {
                usage(options,"Need a file path.");
                return null;
            }

            LogUtils.setOpenNoisyLog(commandLine.hasOption(Const.OPTION_OPEN_NOISY_LOG_LONG));


            List<String> excludedAbi = new ArrayList<>();
            if (commandLine.hasOption(Const.OPTION_EXCLUDE_ABI)) {
                String excludeAbiStr = commandLine.getOptionValue(Const.OPTION_EXCLUDE_ABI);
                if (excludeAbiStr != null && !excludeAbiStr.isEmpty()) {
                    String[] abiArray = excludeAbiStr.split(",");
                    for (String abi : abiArray) {
                        excludedAbi.add(abi.trim());
                    }
                }
            }
            // Phones use ARM; dropping x86/x86_64 shell libs roughly halves the
            // bundled shell size. Opt back in with --include-all-abi.
            if (!commandLine.hasOption(Const.OPTION_INCLUDE_ALL_ABI_LONG)) {
                excludedAbi.add("x86");
                excludedAbi.add("x86_64");
            }

            String filePath = commandLine.getOptionValue(Const.OPTION_INPUT_FILE);
            // Both --vmp (bundled) and --vmp-jar (external) accept rules and
            // coverage. Requiring --vmp-jar here blocked every bundled run.
            if ((commandLine.hasOption("vmp-rules") || commandLine.hasOption("vmp-min-coverage"))
                    && !commandLine.hasOption("vmp-jar")
                    && !commandLine.hasOption(Const.OPTION_VMP_LONG)) {
                usage(options, "VM options require --vmp or --vmp-jar");
                return null;
            }
            if (commandLine.hasOption("vmp-jar")) {
                int minimumCoverage = 0;
                if (commandLine.hasOption("vmp-min-coverage")) {
                    try {
                        minimumCoverage = Integer.parseInt(commandLine.getOptionValue("vmp-min-coverage"));
                    } catch (NumberFormatException e) {
                        throw new IOException("--vmp-min-coverage must be an integer from 0 to 100", e);
                    }
                }
                File rules = commandLine.hasOption("vmp-rules")
                        ? new File(commandLine.getOptionValue("vmp-rules")) : null;
                filePath = VmpStage.convert(new File(filePath),
                        new File(commandLine.getOptionValue("vmp-jar")), rules, minimumCoverage).getAbsolutePath();
            }

            boolean vmpEnabled = commandLine.hasOption(Const.OPTION_VMP_LONG);
            boolean vmpStrict = commandLine.hasOption(Const.OPTION_VMP_STRICT_LONG);
            String vmpRulesFile = commandLine.getOptionValue(Const.OPTION_VMP_RULES_LONG);
            int vmpMinCoverage = 0;
            if (commandLine.hasOption(Const.OPTION_VMP_MIN_COVERAGE_LONG)) {
                try {
                    vmpMinCoverage = Integer.parseInt(
                            commandLine.getOptionValue(Const.OPTION_VMP_MIN_COVERAGE_LONG));
                } catch (NumberFormatException e) {
                    throw new IOException("--vmp-min-coverage must be an integer from 0 to 100", e);
                }
                if (vmpMinCoverage < 0 || vmpMinCoverage > 100) {
                    throw new IOException("--vmp-min-coverage must be between 0 and 100");
                }
            }
            if ((vmpStrict || vmpRulesFile != null || commandLine.hasOption(Const.OPTION_VMP_MIN_COVERAGE_LONG))
                    && !vmpEnabled && !commandLine.hasOption("vmp-jar")) {
                usage(options, "VMP options require --vmp");
                return null;
            }
            boolean compressDex = !commandLine.hasOption(Const.OPTION_NO_COMPRESS_DEX_LONG);
            boolean hollowMethods = commandLine.hasOption(Const.OPTION_HOLLOW_METHODS_LONG);

            int riskCheckFlags = 0;
            if (commandLine.hasOption(Const.OPTION_DISABLE_FRIDA_DETECT_LONG)) {
                riskCheckFlags |= Const.FLAG_DISABLE_FRIDA_DETECT;
            }
            if (commandLine.hasOption(Const.OPTION_DISABLE_CRC_DETECT_LONG)) {
                riskCheckFlags |= Const.FLAG_DISABLE_CRC_DETECT;
            }
            if (commandLine.hasOption(Const.OPTION_DISABLE_ANTI_DEBUG_LONG)) {
                riskCheckFlags |= Const.FLAG_DISABLE_ANTI_DEBUG;
            }
            if (commandLine.hasOption(Const.OPTION_DISABLE_ANTI_ANALYSIS_LONG)) {
                riskCheckFlags |= Const.FLAG_DISABLE_ANTI_ANALYSIS;
            }
            if (commandLine.hasOption(Const.OPTION_DISABLE_ANTI_DUMP_LONG)) {
                riskCheckFlags |= Const.FLAG_DISABLE_ANTI_DUMP;
            }
            if (commandLine.hasOption(Const.OPTION_DISABLE_PTRACE_GUARD_LONG)) {
                riskCheckFlags |= Const.FLAG_DISABLE_PTRACE_GUARD;
            }
            if (commandLine.hasOption(Const.OPTION_DISABLE_ALL_HARDENING_LONG)) {
                riskCheckFlags |= Const.FLAG_DISABLE_ALL_HARDENING;
            }
            if (commandLine.hasOption(Const.OPTION_STRICT_CHECKS_LONG)) {
                riskCheckFlags |= Const.FLAG_STRICT_CHECKS;
            }

            if(filePath.endsWith(".apk")) {
                return new Apk.Builder()
                        .filePath(filePath)
                        .outputPath(commandLine.getOptionValue(Const.OPTION_OUTPUT_PATH))
                        .sign(!commandLine.hasOption(Const.OPTION_NO_SIGN_PACKAGE))
                        .debuggable(commandLine.hasOption(Const.OPTION_DEBUGGABLE_LONG))
                        .appComponentFactory(!commandLine.hasOption(Const.OPTION_DISABLE_APP_COMPONENT_FACTORY_LONG))
                        .dumpCode(commandLine.hasOption(Const.OPTION_DUMP_CODE_LONG))
                        .excludedAbi(excludedAbi)
                        .rulesFile(commandLine.getOptionValue(Const.OPTION_DO_NOT_PROTECT_CLASSES_RULES))
                        .keepClasses(commandLine.hasOption(Const.OPTION_KEEP_CLASSES))
                        .smaller(commandLine.hasOption(Const.OPTION_SMALLER))
                        .protectConfigFile(commandLine.getOptionValue(Const.OPTION_PROTECT_CONFIG))
                        .verifySign(commandLine.hasOption(Const.OPTION_VERIFY_SIGN))
                        .riskCheckFlags(riskCheckFlags)
                        .vmpEnabled(vmpEnabled)
                        .vmpStrict(vmpStrict)
                        .vmpRulesFile(vmpRulesFile)
                        .vmpMinCoverage(vmpMinCoverage)
                        .compressDex(compressDex)
                        .hollowMethods(hollowMethods)
                        .build();
            }
            else if(filePath.endsWith(".aab")) {
                return new Aab.Builder()
                        .filePath(filePath)
                        .outputPath(commandLine.getOptionValue(Const.OPTION_OUTPUT_PATH))
                        .sign(!commandLine.hasOption(Const.OPTION_NO_SIGN_PACKAGE))
                        .debuggable(commandLine.hasOption(Const.OPTION_DEBUGGABLE_LONG))
                        .appComponentFactory(!commandLine.hasOption(Const.OPTION_DISABLE_APP_COMPONENT_FACTORY_LONG))
                        .dumpCode(commandLine.hasOption(Const.OPTION_DUMP_CODE_LONG))
                        .excludedAbi(excludedAbi)
                        .rulesFile(commandLine.getOptionValue(Const.OPTION_DO_NOT_PROTECT_CLASSES_RULES))
                        .keepClasses(commandLine.hasOption(Const.OPTION_KEEP_CLASSES))
                        .smaller(commandLine.hasOption(Const.OPTION_SMALLER))
                        .protectConfigFile(commandLine.getOptionValue(Const.OPTION_PROTECT_CONFIG))
                        .verifySign(commandLine.hasOption(Const.OPTION_VERIFY_SIGN))
                        .riskCheckFlags(riskCheckFlags)
                        .vmpEnabled(vmpEnabled)
                        .vmpStrict(vmpStrict)
                        .vmpRulesFile(vmpRulesFile)
                        .vmpMinCoverage(vmpMinCoverage)
                        .compressDex(compressDex)
                        .hollowMethods(hollowMethods)
                        .build();
            }
            else {
                usage(options, "Unsupported file type!");
            }

        }
        catch (ParseException e) {
            usage(options, e.toString());
        }

        return null;
    }

}
