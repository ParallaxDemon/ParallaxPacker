package com.parallax.keystore;

/**
 * Public descriptor of a managed key. Contains no key material of any kind — no raw bytes,
 * no encoded key reference, no handle that can be exported outside the Keystore.
 */
public final class ManagedKey {
    private final String logicalName;
    private final String keystoreAlias;
    private final int version;
    private final KeyRole role;
    private final KeySecurityLevel securityLevel;
    private final long createdAtMillis;
    private final boolean exportResistanceVerified;
    private final boolean userAuthenticationRequired;

    public ManagedKey(String logicalName, String keystoreAlias, int version, KeyRole role,
                      KeySecurityLevel securityLevel, long createdAtMillis,
                      boolean exportResistanceVerified, boolean userAuthenticationRequired) {
        this.logicalName = logicalName;
        this.keystoreAlias = keystoreAlias;
        this.version = version;
        this.role = role;
        this.securityLevel = securityLevel;
        this.createdAtMillis = createdAtMillis;
        this.exportResistanceVerified = exportResistanceVerified;
        this.userAuthenticationRequired = userAuthenticationRequired;
    }

    public String logicalName() { return logicalName; }
    public String keystoreAlias() { return keystoreAlias; }
    public int version() { return version; }
    public KeyRole role() { return role; }
    public KeySecurityLevel securityLevel() { return securityLevel; }
    public long createdAtMillis() { return createdAtMillis; }
    public boolean exportResistanceVerified() { return exportResistanceVerified; }
    public boolean userAuthenticationRequired() { return userAuthenticationRequired; }

    @Override
    public String toString() {
        return "ManagedKey{" +
                "logicalName='" + logicalName + '\'' +
                ", version=" + version +
                ", role=" + role +
                ", securityLevel=" + securityLevel +
                ", createdAtMillis=" + createdAtMillis +
                ", exportResistanceVerified=" + exportResistanceVerified +
                '}';
    }
}
