package com.parallax.parallax.config;

import com.alibaba.fastjson2.annotation.JSONField;
import org.apache.commons.lang3.StringUtils;
import org.json.JSONObject;

import java.util.Locale;

public class ShellConfig {
    private static final ShellConfig INSTANCE = new ShellConfig();
    private String applicationName;
    private String appComponentFactoryName;

    @JSONField(name = "signature")
    private SignatureConfig signatureConfig;

    @JSONField(name = "shellPkgName")
    private String shellPackageName;

    @JSONField(name = "app_sign_sha256")
    private String appSignSha256;

    @JSONField(name = "dex_sign")
    private String dexSign;

    @JSONField(name = "insns_xor_key")
    private int insnsXorKey;

    // One int, each bit is a switch (1 = disable). See Const.FLAG_DISABLE_*
    @JSONField(name = "risk_check_flags")
    private int riskCheckFlags;

    // ParallaxPacker cross-layer chain block (base64 of the 152-byte PXCB
    // block). Injected by the orchestrator through the environment so the
    // existing protect config format stays backward compatible.
    @JSONField(name = "parallax_chain_block")
    private String chainToken;

    private ShellConfig() {
    }

    public static class SignatureConfig {
        public String getKeystore() {
            return keystore;
        }

        public void setKeystore(String keystore) {
            this.keystore = keystore;
        }

        public String getAlias() {
            return alias;
        }

        public void setAlias(String alias) {
            this.alias = alias;
        }

        public String getStorePassword() {
            return storePassword;
        }

        public void setStorePassword(String storePassword) {
            this.storePassword = storePassword;
        }

        public String getKeyPassword() {
            return keyPassword;
        }

        public void setKeyPassword(String keyPassword) {
            this.keyPassword = keyPassword;
        }

        @JSONField(name = "keystore")
        private String keystore;
        @JSONField(name = "alias")
        private String alias;
        @JSONField(name = "storepass")
        private String storePassword;
        @JSONField(name = "keypass")
        private String keyPassword;

        public SignatureConfig() {
        }

        @Override
        public String toString() {
            return "SignatureConfig[redacted]";
        }
    }

    public static SignatureConfig resolveSigning(SignatureConfig config, java.util.Map<String, String> env) {
        SignatureConfig result = new SignatureConfig();
        if (config != null && (config.getStorePassword() != null || config.getKeyPassword() != null)) {
            throw new IllegalArgumentException("Remove inline passwords; use ANDROID_KEYSTORE_PASSWORD and ANDROID_KEY_PASSWORD");
        }
        result.setKeystore(config == null ? env.get("ANDROID_KEYSTORE_PATH") : config.getKeystore());
        result.setAlias(config == null ? env.get("ANDROID_KEY_ALIAS") : config.getAlias());
        if (StringUtils.isBlank(result.getKeystore()) || !new java.io.File(result.getKeystore()).isFile()
                || StringUtils.isBlank(result.getAlias()) || StringUtils.isEmpty(env.get("ANDROID_KEYSTORE_PASSWORD"))
                || StringUtils.isEmpty(env.get("ANDROID_KEY_PASSWORD"))) {
            throw new IllegalArgumentException("External signing identity required; use --no-sign for unsigned output");
        }
        return result;
    }

    public String getShellPackageName() {
        return shellPackageName;
    }

    public void setShellPackageName(String shellPackageName) {
        this.shellPackageName = shellPackageName;
    }

    public void init(String shellPackageName) {
        ShellConfig shellConfig = getInstance();
        shellConfig.setShellPackageName(shellPackageName);
        init(shellConfig);
    }

    public void init(ShellConfig shellConfig) {
        String requestedPackageName = shellConfig.getShellPackageName();
        if (StringUtils.isBlank(requestedPackageName)
                || Const.SHELL_PACKAGE_NAME_AUTO.equals(requestedPackageName)) {
            requestedPackageName = Const.BRANDED_SHELL_PACKAGE_NAME;
        }
        this.shellPackageName = requestedPackageName;
        this.signatureConfig = shellConfig.getSignatureConfig();
        this.appSignSha256 = shellConfig.getAppSignSha256();
        this.riskCheckFlags = shellConfig.getRiskCheckFlags();
        this.chainToken = shellConfig.getChainToken();
    }

    public String getSlashShellPackageName() {
        return getShellPackageName().replaceAll("\\.", "/");
    }

    public String getAppComponentFactoryName() {
        return appComponentFactoryName;
    }

    public void setAppComponentFactoryName(String appComponentFactoryName) {
        this.appComponentFactoryName = appComponentFactoryName;
    }

    public String getApplicationName() {
        return applicationName;
    }

    public void setApplicationName(String applicationName) {
        this.applicationName = applicationName;
    }

    public SignatureConfig getSignatureConfig() {
        return signatureConfig;
    }

    public void setSignatureConfig(SignatureConfig signatureConfig) {
        this.signatureConfig = signatureConfig;
    }

    public String getAppSignSha256() {
        return appSignSha256;
    }

    public void setAppSignSha256(String appSignSha256) {
        this.appSignSha256 = appSignSha256;
    }


    public String getDexSign() {
        return dexSign;
    }

    public void setDexSign(String dexSign) {
        this.dexSign = dexSign;
    }

    public int getInsnsXorKey() {
        return insnsXorKey;
    }

    public void setInsnsXorKey(int insnsXorKey) {
        this.insnsXorKey = insnsXorKey;
    }

    public int getRiskCheckFlags() {
        return riskCheckFlags;
    }

    public void setRiskCheckFlags(int riskCheckFlags) {
        this.riskCheckFlags = riskCheckFlags;
    }

    public String getChainToken() {
        return chainToken;
    }

    public void setChainToken(String chainToken) {
        this.chainToken = chainToken;
    }

    public String getJniSlashClassName() {
        return String.format(Locale.US, "%s/%s",
                getSlashShellPackageName(),
                Const.KEY_JNI_BASE_CLASS_NAME
        );
    }

    public String getJniClassNameSig() {
        return String.format(Locale.US, "L%s;", getJniSlashClassName());
    }

    public String toJson() {
        JSONObject jsonObject = new JSONObject();
        jsonObject.put("app_name", getApplicationName());
        jsonObject.put("acf_name", getAppComponentFactoryName());
        String jniClassName = getJniSlashClassName();
        jsonObject.put("jni_cls_name", jniClassName);
        if (!StringUtils.isBlank(getAppSignSha256())) {
            jsonObject.put("app_sign_sha256", getAppSignSha256());
        }
        jsonObject.put("dex_sign", getDexSign());
        jsonObject.put("insns_xor_key", getInsnsXorKey());
        jsonObject.put("risk_check_flags", getRiskCheckFlags());
        String block = getChainToken();
        if (StringUtils.isBlank(block)) {
            block = System.getenv("PARALLAX_CHAIN_BLOCK_B64");
        }
        if (!StringUtils.isBlank(block)) {
            jsonObject.put("parallax_chain_block", block);
        }
        return jsonObject.toString();
    }

    public static ShellConfig getInstance() {
        return INSTANCE;
    }

    @Override
    public String toString() {
        return "ShellConfig[signingConfigured=" + (signatureConfig != null) + "]";
    }
}
