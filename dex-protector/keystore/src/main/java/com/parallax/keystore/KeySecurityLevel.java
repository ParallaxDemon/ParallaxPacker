package com.parallax.keystore;

/**
 * Security level of a key as reported by the Android Keystore {@code KeyInfo} / key attestation.
 *
 * <p>This is the only level this module trusts. A caller-supplied claim is never treated as
 * evidence of hardware backing.</p>
 */
public enum KeySecurityLevel {
    /** Dedicated secure hardware (StrongBox). */
    STRONG_BOX,
    /** Trusted execution environment, isolated from Android. */
    TRUSTED_ENVIRONMENT,
    /** Software-only keystore implementation. */
    SOFTWARE,
    /** Security level could not be established. */
    UNKNOWN,
    /** API 23-30 hardware bit without an independently identifiable tier. */
    HARDWARE_UNSPECIFIED;

    public boolean isHardwareBacked() {
        return this == STRONG_BOX || this == TRUSTED_ENVIRONMENT || this == HARDWARE_UNSPECIFIED;
    }

    public boolean isStrongerThan(KeySecurityLevel other) {
        return rank(this) > rank(other);
    }

    private static int rank(KeySecurityLevel level) {
        if (level == null) {
            return -1;
        }
        switch (level) {
            case STRONG_BOX:
                return 2;
            case TRUSTED_ENVIRONMENT:
                return 1;
            case SOFTWARE:
                return 0;
            default:
                return -1;
        }
    }
}
