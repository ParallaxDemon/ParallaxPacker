package com.parallax.parallax.builder;


import com.alibaba.fastjson2.JSON;
import com.iyxan23.zipalignjava.ZipAlign;
import com.parallax.parallax.Parallax;
import com.parallax.parallax.config.Const;
import com.parallax.parallax.config.ProtectRules;
import com.parallax.parallax.config.ShellConfig;
import com.parallax.parallax.dex.JunkCodeGenerator;
import com.parallax.parallax.elf.ReadElf;
import com.parallax.parallax.model.Instruction;
import com.parallax.parallax.model.MultiDexCode;
import com.parallax.parallax.task.ThreadPool;
import com.parallax.parallax.util.ChainUtils;
import com.parallax.parallax.util.CryptoUtils;
import com.parallax.parallax.util.DexUtils;
import com.parallax.parallax.util.FileUtils;
import com.parallax.parallax.util.HexUtils;
import com.parallax.parallax.util.IoUtils;
import com.parallax.parallax.util.KeyUtils;
import com.parallax.parallax.util.LogUtils;
import com.parallax.parallax.util.MultiDexCodeUtils;
import com.parallax.parallax.util.StringUtils;
import com.parallax.parallax.util.VmpStage;
import com.parallax.parallax.util.ZipUtils;

import net.lingala.zip4j.model.enums.CompressionMethod;

import org.apache.commons.lang3.tuple.Pair;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileNotFoundException;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.RandomAccessFile;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.nio.file.StandardCopyOption;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.cert.Certificate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.Enumeration;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

public abstract class AndroidPackage {

    public static abstract class Builder {
        public String filePath = null;
        public String outputPath = null;
        public String packageName = null;
        public boolean debuggable = false;
        public boolean sign = true;
        public boolean appComponentFactory = true;
        public boolean dumpCode = false;
        public List<String> excludedAbi;
        public String rulesFilePath;
        public boolean keepClasses = false;
        public boolean smaller = false;
        public String protectConfigFile = null;
        public boolean verifySign = false;
        public int riskCheckFlags = 0;
        public boolean vmpEnabled = false;
        public boolean vmpStrict = false;
        public String vmpRulesFile = null;
        public int vmpMinCoverage = 0;
        public boolean includeAllAbi = false;
        public boolean compressDex = true;
        // DEX method hollowing is opt-in: ART verifier mismatches on some
        // devices/apps, so the default keeps all method bodies intact.
        public boolean hollowMethods = false;

        public Builder filePath(String path) {
            this.filePath = path;
            return this;
        }

        public Builder outputPath(String outputPath) {
            this.outputPath = outputPath;
            return this;
        }

        public Builder excludedAbi(List<String> excludedAbi) {
            this.excludedAbi = excludedAbi;
            return this;
        }

        public Builder packageName(String packageName) {
            this.packageName = packageName;
            return this;
        }

        public Builder smaller(boolean smaller) {
            this.smaller = smaller;
            return this;
        }

        public Builder protectConfigFile(String protectConfigFile) {
            this.protectConfigFile = protectConfigFile;
            return this;
        }

        public Builder verifySign(boolean verifySign) {
            this.verifySign = verifySign;
            return this;
        }

        public Builder riskCheckFlags(int riskCheckFlags) {
            this.riskCheckFlags = riskCheckFlags;
            return this;
        }

        public Builder vmpEnabled(boolean vmpEnabled) {
            this.vmpEnabled = vmpEnabled;
            return this;
        }

        public Builder vmpStrict(boolean vmpStrict) {
            this.vmpStrict = vmpStrict;
            return this;
        }

        public Builder vmpRulesFile(String vmpRulesFile) {
            this.vmpRulesFile = vmpRulesFile;
            return this;
        }

        public Builder vmpMinCoverage(int vmpMinCoverage) {
            this.vmpMinCoverage = vmpMinCoverage;
            return this;
        }

        public Builder includeAllAbi(boolean includeAllAbi) {
            this.includeAllAbi = includeAllAbi;
            return this;
        }

        public Builder compressDex(boolean compressDex) {
            this.compressDex = compressDex;
            return this;
        }

        public Builder hollowMethods(boolean hollowMethods) {
            this.hollowMethods = hollowMethods;
            return this;
        }

        public Builder debuggable(boolean debuggable) {
            this.debuggable = debuggable;
            return this;
        }

        public Builder sign(boolean sign) {
            this.sign = sign;
            return this;
        }

        public Builder dumpCode(boolean dumpCode) {
            this.dumpCode = dumpCode;
            return this;
        }

        public Builder appComponentFactory(boolean appComponentFactory) {
            this.appComponentFactory = appComponentFactory;
            return this;
        }

        public Builder rulesFile(String rulesFilePath) {
            this.rulesFilePath = rulesFilePath;
            return this;
        }

        public Builder keepClasses(boolean keepClasses) {
            this.keepClasses = keepClasses;
            return this;
        }

        public abstract AndroidPackage build();
    } // Builder

    private String filePath = null;
    private String packageName = null;
    private boolean debuggable = false;
    private boolean sign = true;
    private boolean appComponentFactory = true;
    private boolean dumpCode = false;
    private boolean smaller = false;
    private List<String> excludedAbi;
    private String outputPath = null;
    private String rulesFilePath = null;
    private boolean keepClasses = false;
    private String protectConfigFile;
    private boolean verifySign = false;
    private int riskCheckFlags = 0;
    private boolean vmpEnabled = false;
    private boolean vmpStrict = false;
    private String vmpRulesFile = null;
    private int vmpMinCoverage = 0;
    private boolean includeAllAbi = false;
    private boolean compressDex = true;
    private boolean hollowMethods = false;

    public AndroidPackage(Builder builder) {
        setFilePath(builder.filePath);
        setDebuggable(builder.debuggable);
        setAppComponentFactory(builder.appComponentFactory);
        setSign(builder.sign);
        setPackageName(builder.packageName);
        setDumpCode(builder.dumpCode);
        setExcludedAbi(builder.excludedAbi);
        setOutputPath(builder.outputPath);
        setRulesFilePath(builder.rulesFilePath);
        setKeepClasses(builder.keepClasses);
        setSmaller(builder.smaller);
        setProtectConfigFile(builder.protectConfigFile);
        setVerifySign(builder.verifySign);
        setRiskCheckFlags(builder.riskCheckFlags);
        this.vmpEnabled = builder.vmpEnabled;
        this.vmpStrict = builder.vmpStrict;
        this.vmpRulesFile = builder.vmpRulesFile;
        this.vmpMinCoverage = builder.vmpMinCoverage;
        this.includeAllAbi = builder.includeAllAbi;
        this.compressDex = builder.compressDex;
        this.hollowMethods = builder.hollowMethods;
    }

    public boolean isHollowMethods() {
        return hollowMethods;
    }

    public boolean isVmpEnabled() {
        return vmpEnabled;
    }

    public boolean isVmpStrict() {
        return vmpStrict;
    }

    public String getVmpRulesFile() {
        return vmpRulesFile;
    }

    public int getVmpMinCoverage() {
        return vmpMinCoverage;
    }

    public boolean isIncludeAllAbi() {
        return includeAllAbi;
    }

    public boolean isCompressDex() {
        return compressDex;
    }

    public void setProtectConfigFile(String protectConfigFile) {
        this.protectConfigFile = protectConfigFile;
    }

    public String getProtectConfigFile() {
        return protectConfigFile;
    }

    public void setVerifySign(boolean verifySign) {
        this.verifySign = verifySign;
    }

    public boolean isVerifySign() {
        return verifySign;
    }

    public int getRiskCheckFlags() {
        return riskCheckFlags;
    }

    public void setRiskCheckFlags(int riskCheckFlags) {
        this.riskCheckFlags = riskCheckFlags;
    }

    public boolean isSmaller() {
        return smaller;
    }

    public void setSmaller(boolean smaller) {
        this.smaller = smaller;
    }

    private void setKeepClasses(boolean keepClasses) {
        this.keepClasses = keepClasses;
    }

    public boolean isKeepClasses() {
        return keepClasses;
    }

    private void setRulesFilePath(String rulesFilePath) {
        this.rulesFilePath = rulesFilePath;
    }

    public String getRulesFilePath() {
        return rulesFilePath;
    }

    public String getOutputPath() {
        return outputPath;
    }

    public void setOutputPath(String outputPath) {
        this.outputPath = outputPath;
    }

    public void setExcludedAbi(List<String> excludedAbi) {
        this.excludedAbi = excludedAbi;
    }

    public String getFilePath() {
        return filePath;
    }

    public void setFilePath(String filePath) {
        this.filePath = filePath;
    }

    public boolean isDebuggable() {
        return debuggable;
    }

    public void setDebuggable(boolean debuggable) {
        this.debuggable = debuggable;
    }

    public boolean isSign() {
        return sign;
    }

    public void setSign(boolean sign) {
        this.sign = sign;
    }

    public boolean isAppComponentFactory() {
        return appComponentFactory;
    }

    public void setAppComponentFactory(boolean appComponentFactory) {
        this.appComponentFactory = appComponentFactory;
    }

    public String getPackageName() {
        return packageName;
    }

    public void setPackageName(String packageName) {
        this.packageName = packageName;
    }

    public void setDumpCode(boolean dumpCode) {
        this.dumpCode = dumpCode;
    }

    public boolean isDumpCode() {
        return dumpCode;
    }

    /**
     * Combine the compressed dex file with the shell dex to create a new dex file.
     */
    protected void combineDexZipWithShellDex(String packageMainProcessPath) {
        try {
            File shellDexFile = new File(getProxyDexPath());
            File renameDexFile = new File(getRenameDexPath());

            ShellConfig shellConfig = ShellConfig.getInstance();

            boolean needRename = !org.apache.commons.lang3.StringUtils.isBlank(shellConfig.getShellPackageName())
                    && !Const.DEFAULT_SHELL_PACKAGE_NAME.equals(shellConfig.getShellPackageName());

            if(needRename) {
                DexUtils.renamePackageName(shellDexFile, renameDexFile, shellConfig.getSlashShellPackageName());
            }

            File originalDexZipFile = new File(getOutAssetsDir(packageMainProcessPath).getAbsolutePath() + File.separator + Const.KEY_DEXES_STORE_NAME);
            byte[] zipData = com.android.dex.util.FileUtils.readFile(originalDexZipFile);// Read the zip file as binary data
            byte[] unShellDexArray =  com.android.dex.util.FileUtils.readFile(!needRename ? shellDexFile : renameDexFile); // Read the dex file as binary data
            int zipDataLen = zipData.length;
            int unShellDexLen = unShellDexArray.length;
            LogUtils.info("Dexes zip file size: %s", zipDataLen);
            LogUtils.info("Proxy dex file size: %s", unShellDexLen);
            int totalLen = zipDataLen + unShellDexLen + 4;// An additional 4 bytes are added to store the length
            byte[] newDexBytes = new byte[totalLen]; // Allocate the new length

            // Add the shell code
            System.arraycopy(unShellDexArray, 0, newDexBytes, 0, unShellDexLen);// First, copy the dex content
            // Add the unencrypted zip data
            System.arraycopy(zipData, 0, newDexBytes, unShellDexLen, zipDataLen); // Then copy the APK content after the dex content
            // Add the length of the shell data
            System.arraycopy(FileUtils.intToByte(zipDataLen), 0, newDexBytes, totalLen - 4, 4);// The last 4 bytes are for the length

            // Modify the DEX file size header
            FileUtils.fixFileSizeHeader(newDexBytes);
            // Modify the DEX SHA1 header
            FileUtils.fixSHA1Header(newDexBytes);
            // Modify the DEX CheckSum header
            FileUtils.fixCheckSumHeader(newDexBytes);

            String targetDexFile = getDexDir(packageMainProcessPath) + File.separator + "classes.dex";


            File file = new File(targetDexFile);
            if (!file.exists()) {
                file.createNewFile();
            }

            // Output the new dex file
            try (FileOutputStream localFileOutputStream = new FileOutputStream(targetDexFile)) {
                localFileOutputStream.write(newDexBytes);
                localFileOutputStream.flush();
            }
            LogUtils.info("New Dex file generated: " + targetDexFile);
            // Delete the dex zip package
            FileUtils.deleteRecurse(originalDexZipFile);
            FileUtils.deleteRecurse(renameDexFile);
        }catch (Exception e){
            e.printStackTrace();
        }

    }

    private String getUnsignPackageName(String packageFileName){
        return FileUtils.getNewFileName(packageFileName,"unsign");
    }

    private String getUnzipalignPackageName(String packageFileName){
        return FileUtils.getNewFileName(packageFileName,"unzipalign");
    }

    private String getSignedPackageName(String packageFileName){
        return FileUtils.getNewFileName(packageFileName,"signed");
    }

    public void writeConfig(String packageDir, byte[] key) {
        // ParallaxPacker: when the orchestrator supplies the chain build key,
        // id and the aggregate digest of the source native libraries, derive
        // our own DEX-side digest and seal a 152-byte PXCB block into the
        // encrypted config. The native shell re-derives the same digest from
        // the protected assets at startup and fails closed on mismatch.
        String chainBuildKeyHex = System.getenv("PARALLAX_CHAIN_BUILD_KEY");
        String chainBuildIdHex = System.getenv("PARALLAX_CHAIN_BUILD_ID");
        String chainSoDigestHex = System.getenv("PARALLAX_CHAIN_SO_DIGEST");
        if (chainBuildKeyHex != null && chainBuildIdHex != null && chainSoDigestHex != null) {
            try {
                File assets = getOutAssetsDir(packageDir);
                File codeItem = new File(assets, Const.KEY_CODE_ITEM_STORE_NAME);
                File dexZip = new File(assets, Const.KEY_DEXES_STORE_NAME);
                byte[] dexDigest = ChainUtils.dexDigest(codeItem, dexZip);
                byte[] soDigest = HexUtils.hexStringToByteArray(chainSoDigestHex);
                byte[] buildId = HexUtils.hexStringToByteArray(chainBuildIdHex);
                byte[] buildKey = HexUtils.hexStringToByteArray(chainBuildKeyHex);
                byte[] block = ChainUtils.block(buildId, ShellConfig.getInstance().getRiskCheckFlags(),
                        dexDigest, dexDigest, soDigest, buildKey);
                ShellConfig.getInstance().setChainToken(ChainUtils.blockToBase64(block));
                LogUtils.info("ParallaxPacker chain block sealed into config: "
                        + HexUtils.toHexString(dexDigest));
            } catch (Exception e) {
                throw new IllegalStateException("failed to build ParallaxPacker chain block", e);
            }
        }
        String packageName = getPackageName();
        if (packageName == null || packageName.isEmpty()) {
            throw new IllegalStateException("package name is empty, cannot derive config aes key");
        }
        String buildKey = Parallax.getBuildKey();
        if (buildKey == null || buildKey.isEmpty()) {
            throw new IllegalStateException("parallax build key is missing, cannot derive config aes key");
        }
        File configFile = new File(getOutAssetsDir(packageDir).getAbsolutePath() + File.separator + Const.KEY_SHELL_CONFIG_STORE_NAME);
        ShellConfig shellConfig = ShellConfig.getInstance();
        String json = shellConfig.toJson();
        String keyMaterial = packageName + "_" + buildKey;
        byte[] masterKey = CryptoUtils.hmacSha256(key, keyMaterial);
        byte[] iv = KeyUtils.generateIV(key);
        byte[] secData = CryptoUtils.encryptAuthenticatedConfig(masterKey, iv, json.getBytes(StandardCharsets.UTF_8));
        IoUtils.writeFile(configFile.getAbsolutePath(), secData);
    }

    /**
     * Write proxy ApplicationName
     */
    public abstract void writeProxyAppName(String manifestDir);

    public abstract void writeProxyComponentFactoryName(String manifestDir);

    public abstract void setExtractNativeLibs(String manifestDir);

    public abstract void setDebuggable(String manifestDir,boolean debuggable);

    public File getWorkspaceDir() {
        return FileUtils.getDir(Const.ROOT_OF_OUT_DIR, "parallaxOut-" + Const.RANDOM_DIR_NAME);
    }

    /**
     * Get last process（zipalign，sign）dir
     */
    public File getLastProcessDir() {
        return FileUtils.getDir(Const.ROOT_OF_OUT_DIR, "parallaxLastProcess-" + Const.RANDOM_DIR_NAME);
    }

    protected abstract File getOutAssetsDir(String packageDir);

    public abstract String getLibDir(String packageDir);

    public abstract String getDexDir(String packageDir);

    public File getKeepDexTempDir(String packageDir) {
        return FileUtils.getDir(getDexDir(packageDir), "keep-dex-dir");
    }

    public String getProxyApplicationName() {
        return String.format(Locale.US, "%s.%s", ShellConfig.getInstance().getShellPackageName(), "ProxyApplication");
    }

    public String getProxyComponentFactory() {
        return String.format(Locale.US, "%s.%s", ShellConfig.getInstance().getShellPackageName(), "ProxyComponentFactory");
    }

    protected String getProxyDexPath() {
        return FileUtils.getExecutablePath() + File.separator + "shell-files" + File.separator + "dex" + File.separator + "classes.dex";
    }

    protected String getRenameDexPath() {
        return FileUtils.getExecutablePath() + File.separator + "shell-files" + File.separator + "dex" + File.separator + "rename_classes.dex";
    }

    private void addProxyDex(String packageOutDir) {
        addDex(getProxyDexPath(), packageOutDir);
    }

    protected String getJunkCodeDexPath() {
        return FileUtils.getExecutablePath() + File.separator + "shell-files" + File.separator + "dex" + File.separator + "junkcode.dex";
    }

    protected void addJunkCodeDex(String packageDir) {
        addDex(getJunkCodeDexPath(), getDexDir(packageDir));
    }

    protected void addKeepDexes(String packageDir) {
        File keepDexTempDir = getKeepDexTempDir(packageDir);
        File[] files = keepDexTempDir.listFiles();

        if(files != null) {
            for (File file : files) {
                if(file.getName().endsWith(".dex")) {
                    addDex(file.getAbsolutePath(), getDexDir(packageDir));
                }
            }
        }
    }

    public void compressDexFiles(String packageDir) {
        Map<String, CompressionMethod> rulesMap = new HashMap<>();
        // Deflate the internal DEX archive by default: the shell reads entries
        // through minizip, so STORE is not required. --no-compress-dex restores
        // the old, larger layout for tools that expect raw entries.
        rulesMap.put("classes\\d*.dex",
                isCompressDex() ? CompressionMethod.DEFLATE : CompressionMethod.STORE);
        String unalignedFilePath = getOutAssetsDir(packageDir).getAbsolutePath() + File.separator + Const.KEY_DEXES_STORE_UNALIGNED_NAME;
        String alignedFilePath = getOutAssetsDir(packageDir).getAbsolutePath() + File.separator + Const.KEY_DEXES_STORE_NAME;
        ZipUtils.compress(getDexFiles(getDexDir(packageDir))
                , unalignedFilePath
                , rulesMap
        );
        RandomAccessFile randomAccessFile = null;
        FileOutputStream out = null;
        boolean isAligned = false;
        try {
            randomAccessFile = new RandomAccessFile(unalignedFilePath, "r");
            out = new FileOutputStream(alignedFilePath);
            ZipAlign.alignZip(randomAccessFile, out);
            IoUtils.close(randomAccessFile);
            IoUtils.close(out);
            org.apache.commons.io.FileUtils.forceDelete(new File(unalignedFilePath));
            LogUtils.info("zip aligned: " + alignedFilePath);
            isAligned = true;
        }
        catch (Exception e) {
            LogUtils.warn("WARNING: ZipAlign failed: %s", unalignedFilePath);
        }
        finally {
            IoUtils.close(randomAccessFile);
            IoUtils.close(out);
        }

        if(!isAligned) {
            try {
                Files.move(Paths.get(unalignedFilePath), Paths.get(alignedFilePath), StandardCopyOption.REPLACE_EXISTING);
            }
            catch (Exception e1) {
                e1.printStackTrace();
            }
        }
    }

    public void copyNativeLibs(String packageDir) {
        File sourceDirRoot = new File(FileUtils.getExecutablePath(), "shell-files" + File.separator + "libs");
        File destDirRoot = new File(getOutAssetsDir(packageDir).getAbsolutePath(), Const.KEY_LIBS_DIR_NAME);

        if (!destDirRoot.exists()) {
            destDirRoot.mkdirs();
        }

        File[] abiDirs = sourceDirRoot.listFiles();
        if (abiDirs == null) {
            return;
        }

        for (File abiDir : abiDirs) {
            if (!abiDir.isDirectory()) {
                continue;
            }

            String abiName = abiDir.getName();

            if (excludedAbi != null && excludedAbi.contains(abiName)) {
                LogUtils.info("Skipping excluded ABI: " + abiName);
                continue;
            }

            File destAbiDir = new File(destDirRoot, abiName);
            if (!destAbiDir.exists()) {
                destAbiDir.mkdirs();
            }

            File[] libFiles = abiDir.listFiles();
            if (libFiles == null) {
                continue;
            }

            for (File libFile : libFiles) {
                if (libFile.isFile() && libFile.getName().endsWith(".so")) {
                    File destFile = new File(destAbiDir, libFile.getName());
                    try {
                        Files.copy(libFile.toPath(), destFile.toPath(),
                                StandardCopyOption.REPLACE_EXISTING);
                    } catch (IOException e) {
                        LogUtils.error("Failed to copy library: " + e.getMessage());
                    }
                }
            }
        }
    }

    public void encryptSoFiles(String packageOutDir, byte[] rc4Key){
        File obfDir = new File(getOutAssetsDir(packageOutDir).getAbsolutePath() + File.separator, Const.KEY_LIBS_DIR_NAME);
        File[] soAbiDirs = obfDir.listFiles();
        if(soAbiDirs == null) {
            return;
        }

        for (File soAbiDir : soAbiDirs) {
            File[] soFiles = soAbiDir.listFiles();
            if(soFiles == null) {
                continue;
            }

            for (File soFile : soFiles) {
                if(!soFile.getAbsolutePath().endsWith(".so")) {
                    continue;
                }
                encryptSoFile(soFile, rc4Key);
                writeSoFileCryptKey(soFile, rc4Key);
                // Outer layer: the asset on disk is never a valid ELF image.
                xorShellLibrary(soFile);
            }
        }

    }

    private static void xorShellLibrary(File soFile) {
        try {
            byte[] data = com.android.dex.util.FileUtils.readFile(soFile);
            byte[] key = Const.SHELL_LIB_XOR_KEY;
            // Scramble only the ELF header area. The rest stays compressible,
            // so the protected APK keeps its small size; on disk the asset is
            // still not a loadable ELF image.
            int limit = Math.min(data.length, 4096);
            for (int i = 0; i < limit; i++) {
                data[i] = (byte) (data[i] ^ key[i % key.length]);
            }
            IoUtils.writeFile(soFile.getAbsolutePath(), data, 0);
            LogUtils.info("Anonymized shell library header: %s (%d bytes)", soFile.getName(), data.length);
        } catch (Exception e) {
            throw new IllegalStateException("Cannot protect shell library " + soFile.getName(), e);
        }
    }

    private void encryptSoFile(File soFile, byte[] rc4Key) {
        try (ReadElf readElf = new ReadElf(soFile)) {
            List<ReadElf.SectionHeader> sectionHeaders = readElf.getSectionHeaders();
            for (ReadElf.SectionHeader sectionHeader : sectionHeaders) {
                if(".bitcode".equals(sectionHeader.getName())) {
                    LogUtils.info("start encrypt %s section: %s, offset: %s, size: %s",
                            soFile.getAbsolutePath(),
                            sectionHeader.getName(),
                            HexUtils.toHexString(sectionHeader.getOffset()),
                            sectionHeader.getSize()
                    );

                    byte[] bitcode = IoUtils.readFile(soFile.getAbsolutePath(),
                            sectionHeader.getOffset(),
                            (int)sectionHeader.getSize()
                    );

                    byte[] enc = CryptoUtils.rc4Crypt(rc4Key, bitcode);
                    IoUtils.writeFile(soFile.getAbsolutePath(),enc,sectionHeader.getOffset());
                }
            }
        }
        catch (Exception e) {
            e.printStackTrace();
        }
    }

    private void writeSoFileCryptKey(File soFile, byte[] rc4key) {
        try (ReadElf readElf = new ReadElf(soFile)) {
            ReadElf.Symbol symbol = readElf.getDynamicSymbol(Const.RC4_KEY_SYMBOL);
            if(symbol == null) {
                LogUtils.warn("cannot find symbol in %s, no need write key", soFile.getName());
                return;
            }
            else {
                LogUtils.info("find symbol(%s) in %s", HexUtils.toHexString(symbol.value), soFile.getName());
            }
            long value = symbol.value;
            int shndx = symbol.shndx;
            List<ReadElf.SectionHeader> sectionHeaders = readElf.getSectionHeaders();
            ReadElf.SectionHeader sectionHeader = sectionHeaders.get(shndx);
            long symbolDataOffset = sectionHeader.getOffset() + value - sectionHeader.getAddr();
            LogUtils.info("write symbol data to %s(%s)", soFile.getName(), HexUtils.toHexString(symbolDataOffset));

            IoUtils.writeFile(soFile.getAbsolutePath(),rc4key,symbolDataOffset);
        }
        catch (Exception e) {
            e.printStackTrace();
        }
    }

    public void deleteAllDexFiles(String packageDir){
        List<File> dexFiles = getDexFiles(getDexDir(packageDir));
        for (File dexFile : dexFiles) {
            dexFile.delete();
        }
    }

    private void addDex(String dexFilePath, String dexFilesSavePath){
        File dexFile = new File(dexFilePath);
        List<File> dexFiles = getDexFiles(dexFilesSavePath);
        int newDexNameNumber = dexFiles.size() + 1;
        String newDexPath = dexFilesSavePath + File.separator + "classes.dex";
        if(newDexNameNumber > 1) {
            newDexPath = dexFilesSavePath + File.separator + String.format(Locale.US, "classes%d.dex", newDexNameNumber);
        }
        byte[] dexData = IoUtils.readFile(dexFile.getAbsolutePath());
        IoUtils.writeFile(newDexPath,dexData);
    }

    protected abstract String getManifestFilePath(String packageOutDir);

    public abstract void saveApplicationName(String packageOutDir);

    public abstract void saveAppComponentFactory(String packageOutDir);

    private boolean isSystemComponentFactory(String name){
        if(name.equals("androidx.core.app.CoreComponentFactory") || name.equals("android.support.v4.app.CoreComponentFactory")){
            return true;
        }
        return false;
    }

    public boolean isAndroidPackageFile(File f) {
        return f.getAbsolutePath().endsWith(".apk")
                || f.getAbsolutePath().endsWith(".aab");
    }

    public void extractDexCode(String packageDir, String dexCodeSavePath) {
        List<File> dexFiles = getDexFiles(getDexDir(packageDir));
        Map<Integer,List<Instruction>> instructionMap = new ConcurrentHashMap<>();
        String appNameNew = Const.KEY_CODE_ITEM_STORE_NAME;
        String dataOutputPath = dexCodeSavePath + File.separator + appNameNew;

        CountDownLatch countDownLatch = new CountDownLatch(dexFiles.size());
        AtomicReference<Throwable> extractionFailure = new AtomicReference<>();
        AtomicInteger totalClassesCount = new AtomicInteger(0);
        AtomicInteger keepClassesCount = new AtomicInteger(0);

        ShellConfig shellConfig = ShellConfig.getInstance();
        if (!isHollowMethods()) {
            // Safe default: keep every method body intact. ART verifier
            // mismatches on some devices; VMP/hardening still apply.
            ProtectRules.getInstance().setExcludeRules(new String[]{".*"});
        }
        if (shellConfig.getInsnsXorKey() == 0) {
            int key = new SecureRandom().nextInt();
            if (key == 0) {
                key = 0x6f3a2c1d;
            }
            shellConfig.setInsnsXorKey(key);
        }
        try (ThreadPool workers = new ThreadPool()) {
          for(File dexFile : dexFiles) {
            workers.execute(() -> {
                try {
                final int dexNo = DexUtils.getDexNumber(dexFile.getName());
                if(dexNo < 0) {
                    throw new IllegalArgumentException("Unexpected dex name: " + dexFile.getName());
                }

                File injectedDexFile = new File(dexFile.getAbsolutePath() + "_inject.dex");

                if (isHollowMethods()) {
                    try {
                        DexUtils.injectInvokeMethod(dexFile.getAbsolutePath(),
                                injectedDexFile.getAbsolutePath(),
                                shellConfig.getJniClassNameSig()
                        );

                        Files.move(injectedDexFile.toPath(), dexFile.toPath(), StandardCopyOption.REPLACE_EXISTING);
                    }
                    catch (Exception e) {
                        injectedDexFile.delete();
                        throw new IllegalStateException("DEX JNI injection failed: " + dexFile.getName(), e);
                    }
                }

                if(isKeepClasses() && DexUtils.dexContainsKeepInPlace(dexFile)) {
                    // Skip split entirely for dexes containing keep-in-place classes (e.g. Compose):
                    // the re-partition would break Compose's cross-dex interface linking and cause IncompatibleClassChangeError.
                    // The dex still goes through extractAllMethods (rule-matched classes are skipped as usual); it is just not split.
                    LogUtils.info("Skip split for dex with keep-in-place classes (e.g. Compose): %s", dexFile.getName());
                }
                else if(isKeepClasses()) {
                    File keepDex = new File(getKeepDexTempDir(packageDir).getAbsolutePath() + File.separator + dexFile.getName());
                    File splitDex = new File(dexFile.getAbsolutePath() + "_split.dex");

                    try {
                        Pair<Integer, Integer> classesCountPair = DexUtils.splitDex(dexFile, keepDex, splitDex);

                        keepClassesCount.set(keepClassesCount.get() + classesCountPair.getKey());
                        totalClassesCount.set(totalClassesCount.get() + classesCountPair.getValue());

                        Files.move(splitDex.toPath(), dexFile.toPath(), StandardCopyOption.REPLACE_EXISTING);
                    } catch (Exception e) {
                        keepDex.delete();
                        splitDex.delete();
                        throw new IllegalStateException("DEX split failed: " + dexFile.getName(), e);
                    }
                }

                String extractedDexName = dexFile.getName().endsWith(".dex") ? dexFile.getName().replaceAll("\\.dex$", "_extracted.dat") : "_extracted.dat";
                File extractedDexFile = new File(dexFile.getParent(), extractedDexName);

                boolean obfuscate = !isSmaller();
                List<Instruction> ret = DexUtils.extractAllMethods(dexFile, extractedDexFile, getPackageName(), isDumpCode(), obfuscate);
                instructionMap.put(dexNo, ret);

                File dexFileRightHashes = new File(dexFile.getParent(), FileUtils.getNewFileSuffix(dexFile.getName(),"dat"));

                try {
                    DexUtils.writeHashes(extractedDexFile, dexFileRightHashes);
                    Files.move(dexFileRightHashes.toPath(), dexFile.toPath(), StandardCopyOption.REPLACE_EXISTING);
                }
                catch (Exception e) {
                    throw new IllegalStateException("DEX hash update failed: " + dexFile.getName(), e);
                }
                finally {
                    if(extractedDexFile.exists()) {
                        extractedDexFile.delete();
                    }
                }

                if("classes.dex".equals(dexFile.getName())) {
                    String dexSignature = DexUtils.getDexSignature(dexFile);
                    ShellConfig.getInstance().setDexSign(dexSignature);
                }
                } catch (Throwable failure) {
                    extractionFailure.compareAndSet(null, failure);
                } finally {
                    countDownLatch.countDown();
                }
            });

        }

        }

        try {
            countDownLatch.await();
        }
        catch (InterruptedException e){
            Thread.currentThread().interrupt();
            throw new IllegalStateException("Interrupted while protecting DEX files", e);
        }

        if (extractionFailure.get() != null) {
            throw new IllegalStateException("DEX protection failed; output must not be packaged", extractionFailure.get());
        }

        if(isKeepClasses()) {
            LogUtils.info("Keep classes: %d, total classes: %d", keepClassesCount.get(), totalClassesCount.get());
        }
        MultiDexCode multiDexCode = MultiDexCodeUtils.makeMultiDexCode(instructionMap);

        MultiDexCodeUtils.writeMultiDexCode(dataOutputPath,multiDexCode);

    }
    /**
     * Get all dex files
     */
    public List<File> getDexFiles(String dir) {
        List<File> dexFiles = new ArrayList<>();
        File dirFile = new File(dir);
        File[] files = dirFile.listFiles();
        if(files != null) {
            Arrays.stream(files).filter(it -> it.getName().endsWith(".dex")).forEach(dexFiles::add);
        }
        return dexFiles;
    }

    protected void buildPackage(String originPackagePath, String unpackFilePath, String savePath) {
        String outputPath = getOutputPath();
        File outputPathFile;
        String outputDir;
        String resultFileName = null;
        ShellConfig shellConfig = ShellConfig.getInstance();

        if (outputPath != null) {
            outputPathFile = new File(outputPath);
            if (isAndroidPackageFile(outputPathFile)) {
                outputPathFile = new File(outputPath.contains(File.separator) ? outputPath : "." + File.separator + outputPath);

                outputDir = outputPathFile.getParent();
                resultFileName = outputPathFile.getName();
            } else {
                outputDir = outputPath;
            }
        } else {
            outputDir = savePath;
        }

        File outputDirFile = new File(outputDir);
        if (!outputDirFile.exists()) {
            outputDirFile.mkdirs();
        }

        String originPackageName = new File(originPackagePath).getName();

        String unzipalignPackagePath = outputDir
                + File.separator
                + (resultFileName != null ? "temp_" + resultFileName : getUnzipalignPackageName(originPackageName));

        if(isSmaller()) {
            LogUtils.info("Used smaller option");
        }
        ZipUtils.zip(unpackFilePath, unzipalignPackagePath, isSmaller());

        String unsignedPackagePath = outputDir
                + File.separator
                + (resultFileName != null ? "unsigned_" + resultFileName : getUnsignPackageName(originPackageName));

        boolean zipalignSuccess = false;

        try {
            zipalign(unzipalignPackagePath, unsignedPackagePath);
            zipalignSuccess = true;
            LogUtils.info("zipalign success.");
        } catch (Exception e) {
            LogUtils.error("zipalign failed!");
        }

        String willSignPackagePath = zipalignSuccess ? unsignedPackagePath : unzipalignPackagePath;

        boolean signResult = false;

        String signedPackagePath = outputDir
                + File.separator
                + (resultFileName != null ? resultFileName : getSignedPackageName(originPackageName));

        if(isSign()) {
            ShellConfig.SignatureConfig identity = shellConfig.getSignatureConfig();
            signResult = sign(willSignPackagePath, identity.getKeystore(), signedPackagePath,
                    identity.getAlias());
            if (!signResult || !new File(signedPackagePath).isFile()) {
                throw new IllegalStateException("Package signing failed");
            }
        }
        else {
            try {
                if(outputPath != null) {
                    Files.copy(Paths.get(willSignPackagePath), Paths.get(signedPackagePath),
                            StandardCopyOption.REPLACE_EXISTING);
                }
            } catch (IOException error) {
                throw new IllegalStateException("Unsigned output could not be written", error);
            }
        }

        File willSignPackageFile = new File(willSignPackagePath);
        File signedPackageFile = new File(signedPackagePath);
        File idsigFile = new File(signedPackagePath + ".idsig");

        LogUtils.info("unsign package file: %s, exists: %s", willSignPackageFile.getAbsolutePath(), willSignPackageFile.exists());

        String resultPath = signedPackageFile.exists() ? signedPackageFile.getAbsolutePath() : willSignPackageFile.getAbsolutePath();

        if (signResult && willSignPackageFile.exists()) {
            willSignPackageFile.delete();
        }

        if(signResult) {
            LogUtils.info("signed package file: " + signedPackageFile.getAbsolutePath());
        }

        if(zipalignSuccess) {
            try {
                Files.deleteIfExists(Paths.get(unzipalignPackagePath));
            }catch (Exception e){
                LogUtils.debug("unzipalign package path err = %s", e);
            }
        }

        if (idsigFile.exists()) {
            idsigFile.delete();
        }

        try {
            validateProtectedOutput(resultPath);
        } catch (IOException e) {
            throw new IllegalStateException("Protected output validation failed: " + e.getMessage(), e);
        }
        LogUtils.info("protected package output path: " + resultPath + "\n");
    }

    /**
     * Force a full CRC pass and confirm the shell assets survived packing.
     * A broken output must fail here instead of reaching a device.
     */
    private static void validateProtectedOutput(String path) throws IOException {
        File file = new File(path);
        if (!file.exists() || file.length() < 22) {
            throw new IOException("Protected output is missing or empty: " + path);
        }
        boolean config = false;
        boolean shellDex = false;
        boolean shellLib = false;
        byte[] buffer = new byte[8192];
        try (ZipFile zip = new ZipFile(file)) {
            Enumeration<? extends ZipEntry> entries = zip.entries();
            while (entries.hasMoreElements()) {
                ZipEntry entry = entries.nextElement();
                String name = entry.getName();
                if (Const.KEY_SHELL_CONFIG_STORE_NAME.equals(name)
                        || name.endsWith("/" + Const.KEY_SHELL_CONFIG_STORE_NAME)) {
                    config = true;
                }
                // The original DEX zip is appended inside the shell classes.dex
                // and removed from assets, so validate the shell dex instead.
                if (name.endsWith("classes.dex")) {
                    shellDex = true;
                }
                if (name.endsWith("ParallaxLover.so")) {
                    shellLib = true;
                }
                if (!entry.isDirectory()) {
                    try (InputStream in = zip.getInputStream(entry)) {
                        while (in.read(buffer) != -1) {
                            // reading verifies the entry CRC
                        }
                    }
                }
            }
        }
        if (!config || !shellDex || !shellLib) {
            throw new IOException("Protected output is missing shell assets (config="
                    + config + ", shellDex=" + shellDex + ", shellLib=" + shellLib + ")");
        }
    }

    protected abstract boolean sign(String packagePath, String keyStorePath, String signedPackagePath,
                                    String keyAlias);

    private static void zipalign(String inputPackagePath, String outputPackagePath) throws Exception{
        try (RandomAccessFile in = new RandomAccessFile(inputPackagePath, "r");
             FileOutputStream out = new FileOutputStream(outputPackagePath)) {
            ZipAlign.alignZip(in, out);
        }
    }

    private void processRuleFile() {
        try {
            if(!org.apache.commons.lang3.StringUtils.isBlank(getRulesFilePath())) {
                File file = new File(getRulesFilePath());
                LogUtils.debug("Exclude rules file: %s", file);
                List<String> strings = com.google.common.io.Files.readLines(file, StandardCharsets.UTF_8);
                ProtectRules protectRules = ProtectRules.getInstance();
                if (!strings.isEmpty()) {
                    protectRules.setExcludeRules(strings.toArray(String[]::new));
                } else {
                    LogUtils.debug("Exclude rules file is empty", file);

                }
            }
        }
        catch (IOException e) {
            LogUtils.info("Exclude rules file is unavailable: %s", e.getMessage());
        }
    }

    private void processProtectConfigFile() {
        // Default shell package uses placeholder "<random>", resolved later to "{appPackage}.shell"
        String autoShellPackageName = Const.SHELL_PACKAGE_NAME_AUTO;
        if(org.apache.commons.lang3.StringUtils.isBlank(getProtectConfigFile())) {
            ShellConfig.getInstance().init(autoShellPackageName);
            return;
        }

        try {
            LogUtils.info("Read config file: %s", getProtectConfigFile());
            byte[] bytes = IoUtils.readFile(getProtectConfigFile());
            String configData = new String(bytes, StandardCharsets.UTF_8);
            ShellConfig shellConfigFromFile = JSON.parseObject(configData, ShellConfig.class);

            if(shellConfigFromFile != null) {
                ShellConfig shellConfig = ShellConfig.getInstance();
                if(Const.SHELL_PACKAGE_NAME_AUTO.equals(shellConfigFromFile.getShellPackageName())) {
                    shellConfigFromFile.setShellPackageName(autoShellPackageName);
                }

                LogUtils.info("Use config: %s", shellConfigFromFile);
                shellConfig.init(shellConfigFromFile);

            }
            else {
                throw new IllegalArgumentException("Empty configuration");
            }

        } catch (Exception e) {
            throw new IllegalArgumentException("Could not read package configuration");
        }
    }

    /**
     * Resolve auto shell package name to "{applicationPackage}.shell" after package name is known.
     */
    public void resolveDefaultShellPackageName() {
        ShellConfig shellConfig = ShellConfig.getInstance();
        if (!Const.SHELL_PACKAGE_NAME_AUTO.equals(shellConfig.getShellPackageName())) {
            return;
        }

        String packageName = getPackageName();
        if (org.apache.commons.lang3.StringUtils.isBlank(packageName)) {
            String fallback = StringUtils.generateIdentifier(10);
            shellConfig.setShellPackageName(fallback);
            LogUtils.warn("Package name is empty, fallback to random shell package name: %s", fallback);
            return;
        }

        String shellPackageName = packageName + ".shell";
        shellConfig.setShellPackageName(shellPackageName);
        LogUtils.info("Shell package name: %s", shellPackageName);
    }

    private KeyStore loadKeyStore(InputStream inputStream, char[] password) {
        byte[] data;
        try {
            ByteArrayOutputStream baos = new ByteArrayOutputStream();
            byte[] buf = new byte[4096];
            int n;
            while ((n = inputStream.read(buf)) != -1) {
                baos.write(buf, 0, n);
            }
            data = baos.toByteArray();
        } catch (IOException e) {
            return null;
        }
        for (String type : new String[]{"JKS", "PKCS12", "BKS"}) {
            try {
                KeyStore ks = KeyStore.getInstance(type);
                ks.load(new ByteArrayInputStream(data), password);
                LogUtils.info("Loaded keystore as " + type);
                return ks;
            } catch (Exception ignored) {
            }
        }
        return null;
    }

    private String computeSignatureSha256() {
        ShellConfig shellConfig = ShellConfig.getInstance();
        ShellConfig.SignatureConfig sigConfig = shellConfig.getSignatureConfig();

        String alias = sigConfig.getAlias();
        char[] pwdChars = System.getenv("ANDROID_KEYSTORE_PASSWORD").toCharArray();
        try {
            KeyStore ks;
            try (FileInputStream fis = new FileInputStream(sigConfig.getKeystore())) {
                ks = loadKeyStore(fis, pwdChars);
            }

            if (ks == null) {
                LogUtils.error("Failed to load keystore");
                return null;
            }

            Certificate cert = ks.getCertificate(alias);
            if (cert == null) {
                LogUtils.error("Signing certificate not found");
                return null;
            }

            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] hash = md.digest(cert.getEncoded());

            StringBuilder sb = new StringBuilder();
            for (byte b : hash) {
                sb.append(String.format(Locale.US, "%02x", b));
            }
            return sb.toString();

        } catch (Exception e) {
            LogUtils.error("Failed to compute certificate SHA-256");
            return null;
        } finally {
            Arrays.fill(pwdChars, '\0');
        }
    }

    /**
     * Layer 1 of the multi-layer pipeline: virtualize selected methods into a
     * randomized native dex-vm before the DEX shell is applied. A failed pass
     * only warns by default, so arbitrary apps still protect cleanly.
     */
    protected void runVmpIfNeeded() {
        if (!isVmpEnabled()) {
            return;
        }
        try {
            File converter = VmpStage.bundledConverter();
            File rules = org.apache.commons.lang3.StringUtils.isBlank(getVmpRulesFile())
                    ? null : new File(getVmpRulesFile());
            File converted = VmpStage.convert(new File(getFilePath()), converter,
                    rules, getVmpMinCoverage());
            setFilePath(converted.getAbsolutePath());
            LogUtils.info("VMP layer completed: %s", converted.getAbsolutePath());
        } catch (Exception e) {
            if (isVmpStrict()) {
                throw new IllegalStateException("VMP layer failed", e);
            }
            LogUtils.warn("VMP layer unavailable, using DEX shell only: %s", e.getMessage());
        }
    }

    /**
     * Keep framework-facing entry points intact. These classes are loaded by
     * the platform (often before/around the shell's DefineClass hook), so
     * hollowing them is the main source of VerifyError / ClassNotFound crashes
     * on arbitrary apps.
     */
    protected void keepManifestClasses(List<String> names, String packageName) {
        if (names == null || names.isEmpty()) {
            return;
        }
        ProtectRules.getInstance().addExactClasses(names, packageName);
        LogUtils.info("Auto-kept %d manifest component class(es)", names.size());
    }

    /** Package attribute is optional in split APKs / some bundles. */
    protected String resolvePackageName(String packageName, File inputFile) {
        if (packageName != null && !packageName.trim().isEmpty()) {
            return packageName.trim();
        }
        String base = inputFile.getName();
        int dot = base.lastIndexOf('.');
        if (dot > 0) {
            base = base.substring(0, dot);
        }
        String safe = base.replaceAll("[^A-Za-z0-9_]", "_");
        if (safe.isEmpty() || Character.isDigit(safe.charAt(0))) {
            safe = "app_" + safe;
        }
        String fallback = "parallax." + safe;
        LogUtils.warn("Manifest package missing, derived fallback: %s", fallback);
        return fallback;
    }

    public void protect() throws IOException {
        ProtectRules.reset();
        String path = "shell-files";
        File shellFiles = new File(FileUtils.getExecutablePath() + File.separator + path);
        if(!shellFiles.exists()) {
            String msg = "Cannot find directory: shell-files!" + shellFiles;
            LogUtils.error(msg);
            throw new FileNotFoundException(msg);
        }

        File willProtectFile = new File(getFilePath());

        if(!willProtectFile.exists()){
            String msg = String.format(Locale.US, "File not exists: %s", getFilePath());
            throw new FileNotFoundException(msg);
        }

        processRuleFile();
        processProtectConfigFile();

        ShellConfig shellConfig = ShellConfig.getInstance();
        if (isSign() || isVerifySign()) {
            shellConfig.setSignatureConfig(ShellConfig.resolveSigning(shellConfig.getSignatureConfig(), System.getenv()));
        }
        // Merge CLI flags into config-file flags (each bit = one switch)
        shellConfig.setRiskCheckFlags(shellConfig.getRiskCheckFlags() | getRiskCheckFlags());

        if (isVerifySign()) {
            String sha256 = computeSignatureSha256();
            if (sha256 != null) {
                shellConfig.setAppSignSha256(sha256);
                LogUtils.info("Signature verification enabled, SHA-256: " + sha256);
            } else {
                throw new IllegalStateException("Cannot establish signing identity");
            }
        }

        JunkCodeGenerator.generateJunkCodeDex(new File(getJunkCodeDexPath()));
    }

}
