package com.parallax.keystore;

import com.parallax.keystore.exceptions.HardwareUnavailableException;
import com.parallax.keystore.exceptions.SoftwareBackedKeyRejectedException;

/**
 * Immutable policy controlling where keys may live and when they may be used.
 *
 * <p>The default built by {@link #builder()} is the strict hardware-only policy: a generated key
 * whose {@code KeyInfo} reports software backing is deleted and rejected, it is never returned to
 * the caller. No policy silently downgrades a hardware request to software.</p>
 */
public final class KeyPolicy {
    public static final KeyPolicy STRONGBOX_REQUIRED = strongBoxOnly();
    public static final KeyPolicy HARDWARE_REQUIRED = builder().preferStrongBox(false).build();
    public static final KeyPolicy TEE_REQUIRED = builder().requireTee(true).build();
    public static final KeyPolicy STRONGBOX_PREFERRED_WITH_TEE_FALLBACK = hardwareOnly();
    private final boolean preferStrongBox;
    private final boolean requireHardwareBacked;
    private final boolean rejectSoftwareBacked;
    private final boolean requireStrongBox;
    private final boolean requireTee;
    private final boolean allowTeeFallback;
    private final boolean requireUserAuthentication;
    private final int userAuthenticationValiditySeconds;
    private final boolean invalidateOnBiometricEnrollment;
    private final boolean requireUnlockedDevice;
    private final boolean requireAttestation;

    private KeyPolicy(Builder b) {
        requireTee = b.requireTee;
        preferStrongBox = !requireTee && b.preferStrongBox;
        this.requireHardwareBacked = b.requireHardwareBacked;
        this.rejectSoftwareBacked = b.rejectSoftwareBacked;
        this.requireStrongBox = b.requireStrongBox || (!requireTee && !b.allowTeeFallback);
        this.allowTeeFallback = !requireTee && !requireStrongBox && b.allowTeeFallback;
        this.requireUserAuthentication = b.requireUserAuthentication;
        this.userAuthenticationValiditySeconds = b.userAuthenticationValiditySeconds;
        this.invalidateOnBiometricEnrollment = b.invalidateOnBiometricEnrollment;
        this.requireUnlockedDevice = b.requireUnlockedDevice;
        this.requireAttestation = b.requireAttestation;
    }

    public boolean requireHardwareBacked() { return requireHardwareBacked; }
    public boolean rejectSoftwareBacked() { return rejectSoftwareBacked; }
    public boolean requireStrongBox() { return requireStrongBox; }
    public boolean requireTee() { return requireTee; }

    void verifyBacking(KeySecurityLevel level) {
        if (level == null || level == KeySecurityLevel.UNKNOWN
                || (!level.isHardwareBacked() && (requireHardwareBacked || rejectSoftwareBacked))) {
            throw new SoftwareBackedKeyRejectedException("Hardware backing not established");
        }
        if (requireStrongBox && level != KeySecurityLevel.STRONG_BOX)
            throw new HardwareUnavailableException("StrongBox required");
        if (requireTee && level != KeySecurityLevel.TRUSTED_ENVIRONMENT)
            throw new HardwareUnavailableException("Verified TEE required");
    }

    void verifyAuthentication(boolean required, boolean enforcedByHardware, int seconds) {
        if (!requireUserAuthentication) return;
        if (!required || seconds <= 0 || seconds > userAuthenticationValiditySeconds)
            throw new HardwareUnavailableException("Timed authentication policy not satisfied");
        if ((requireHardwareBacked || rejectSoftwareBacked) && !enforcedByHardware)
            throw new HardwareUnavailableException("Hardware-enforced authentication required");
    }
    public boolean allowTeeFallback() { return allowTeeFallback; }
    public boolean requireUserAuthentication() { return requireUserAuthentication; }
    public int userAuthenticationValiditySeconds() { return userAuthenticationValiditySeconds; }
    public boolean invalidateOnBiometricEnrollment() { return invalidateOnBiometricEnrollment; }
    public boolean requireUnlockedDevice() { return requireUnlockedDevice; }
    public boolean requireAttestation() { return requireAttestation; }
    public boolean preferStrongBox() { return preferStrongBox; }

    /** Strict hardware-only: StrongBox when available, otherwise TEE, never software. */
    public static KeyPolicy hardwareOnly() {
        return builder().build();
    }

    /** StrongBox mandatory. Devices without StrongBox fail explicitly, no TEE fallback. */
    public static KeyPolicy strongBoxOnly() {
        return builder().requireStrongBox(true).allowTeeFallback(false).build();
    }

    /** Requires generation of a signing certificate chain; validation belongs on the server. */
    public static KeyPolicy hardwareOnlyWithAttestation() {
        return builder().requireAttestation(true).build();
    }

    /**
     * Explicit software policy for local/emulator tests only. Production callers must not use
     * this. It is included so unsupported-device behavior is opt-in and visible, never a silent
     * fallback inside the hardware policy.
     */
    public static KeyPolicy softwareAllowedForLocalTestsOnly() {
        return builder().requireHardwareBacked(false).rejectSoftwareBacked(false).build();
    }

    public static Builder builder() {
        return new Builder();
    }

    public static final class Builder {
        private boolean preferStrongBox = true;
        public Builder preferStrongBox(boolean value) { preferStrongBox = value; return this; }
        private boolean requireHardwareBacked = true;
        private boolean rejectSoftwareBacked = true;
        private boolean requireStrongBox = false;
        private boolean requireTee;
        private boolean allowTeeFallback = true;
        private boolean requireUserAuthentication = false;
        private int userAuthenticationValiditySeconds = 30;
        private boolean invalidateOnBiometricEnrollment = true;
        private boolean requireUnlockedDevice = true;
        private boolean requireAttestation = false;

        public Builder requireHardwareBacked(boolean v) { this.requireHardwareBacked = v; return this; }
        public Builder rejectSoftwareBacked(boolean v) { this.rejectSoftwareBacked = v; return this; }
        public Builder requireStrongBox(boolean v) { this.requireStrongBox = v; return this; }
        /** Exact TEE only. Use HARDWARE_REQUIRED to accept either hardware tier. */
        public Builder requireTee(boolean v) { this.requireTee = v; return this; }
        public Builder allowTeeFallback(boolean v) { this.allowTeeFallback = v; return this; }
        public Builder requireUserAuthentication(boolean v) { this.requireUserAuthentication = v; return this; }
        public Builder userAuthenticationValiditySeconds(int v) {
            this.userAuthenticationValiditySeconds = v;
            return this;
        }
        public Builder invalidateOnBiometricEnrollment(boolean v) {
            this.invalidateOnBiometricEnrollment = v;
            return this;
        }
        public Builder requireUnlockedDevice(boolean v) { this.requireUnlockedDevice = v; return this; }
        public Builder requireAttestation(boolean v) { this.requireAttestation = v; return this; }

        public KeyPolicy build() {
            if (requireTee && (requireStrongBox
                    || !requireHardwareBacked || !rejectSoftwareBacked)) {
                throw new IllegalArgumentException("Exact TEE conflicts with selected hardware policy");
            }
            if (!requireTee && (requireStrongBox || !allowTeeFallback)
                    && (!requireHardwareBacked || !rejectSoftwareBacked)) {
                throw new IllegalArgumentException("StrongBox requires hardware and software rejection");
            }
            if (requireUserAuthentication && userAuthenticationValiditySeconds <= 0) {
                throw new IllegalArgumentException("Authentication validity must be positive");
            }
            return new KeyPolicy(this);
        }
    }
}
