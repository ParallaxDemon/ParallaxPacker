package com.parallax.keystore;

/** Purpose-bound key roles. One role = one alias = one non-exportable key. */
public enum KeyRole {
    /** AES-256-GCM authenticated encryption / decryption. */
    AEAD(new int[] { 0, 1 }, "AES"),
    /** ECDSA P-256 sign / verify. */
    SIGNING(new int[] { 2, 3 }, "EC");

    private final int[] attestationPurposes;
    private final String keyAlgorithm;

    KeyRole(int[] attestationPurposes, String keyAlgorithm) {
        this.attestationPurposes = attestationPurposes;
        this.keyAlgorithm = keyAlgorithm;
    }

    /** Purpose values as encoded in the key attestation extension (KM_TAG_PURPOSE). */
    public int[] attestationPurposes() {
        return attestationPurposes.clone();
    }

    public String keyAlgorithm() {
        return keyAlgorithm;
    }
}
