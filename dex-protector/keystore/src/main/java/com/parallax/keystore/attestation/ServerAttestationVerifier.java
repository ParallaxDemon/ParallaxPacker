package com.parallax.keystore.attestation;

import com.parallax.keystore.KeySecurityLevel;

import java.io.ByteArrayInputStream;
import java.security.MessageDigest;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.cert.CertPathValidator;
import java.security.cert.PKIXParameters;
import java.security.cert.TrustAnchor;
import java.security.interfaces.ECPublicKey;
import java.math.BigInteger;
import java.util.Arrays;
import java.util.Collections;
import java.util.Date;
import java.util.LinkedHashSet;
import java.util.Set;

/**
 * Pure-JVM server-side verifier for Android key attestation.
 *
 * <p>The client's claimed security level is ignored. Trust comes from a pinned root certificate
 * fingerprint, the signed certificate chain, a fresh server challenge in the attestation
 * extension, package/signature binding and atomic consumption of the server challenge.</p>
 *
 * <p>This class has no Android dependency and can be called from any backend service.</p>
 */
public final class ServerAttestationVerifier {

    public enum Reason {
        OK,
        MALFORMED_PROOF,
        CHALLENGE_MISMATCH,
        STALE_PROOF,
        REPLAY,
        UNTRUSTED_ROOT,
        INVALID_CHAIN,
        INVALID_EXTENSION,
        SECURITY_LEVEL_TOO_LOW,
        PURPOSE_MISMATCH,
        PACKAGE_MISMATCH,
        SIGNATURE_MISMATCH,
        KEY_MISMATCH,
        POLICY_REJECTED
    }

    public static final class Policy {
        private final Set<String> trustedRootFingerprintsSha256;
        private final String expectedPackageName;
        private final Set<String> expectedSignatureDigestSha256;
        private final long maxAgeMillis;
        private final KeySecurityLevel minimumSecurityLevel;
        private final boolean requireStrongBox;
        private final int expectedKeyPurpose;
        private final AttestationReplayCache replayCache;
        private final Set<BigInteger> blocked;
        private final long validUntil;
        private final long issuedAt;

        private Policy(Builder b) {
            this.trustedRootFingerprintsSha256 = Collections.unmodifiableSet(
                    new LinkedHashSet<>(b.trustedRootFingerprintsSha256));
            this.expectedPackageName = b.expectedPackageName;
            this.expectedSignatureDigestSha256 = Collections.unmodifiableSet(
                    new LinkedHashSet<>(b.expectedSignatureDigestSha256));
            this.maxAgeMillis = b.maxAgeMillis;
            this.minimumSecurityLevel = b.minimumSecurityLevel;
            this.requireStrongBox = b.requireStrongBox;
            this.expectedKeyPurpose = b.expectedKeyPurpose;
            this.replayCache = b.replayCache;
            blocked = new LinkedHashSet<>(b.blocked);
            validUntil = b.validUntil;
            issuedAt = b.issuedAt;
        }

        public static Builder builder() {
            return new Builder();
        }

        public static final class Builder {
            private final Set<String> trustedRootFingerprintsSha256 = new LinkedHashSet<>();
            private final Set<String> expectedSignatureDigestSha256 = new LinkedHashSet<>();
            private String expectedPackageName;
            private long maxAgeMillis = 5 * 60 * 1000L;
            private KeySecurityLevel minimumSecurityLevel = KeySecurityLevel.TRUSTED_ENVIRONMENT;
            private boolean requireStrongBox = false;
            private int expectedKeyPurpose = 2;
            private AttestationReplayCache replayCache;
            private Set<BigInteger> blocked;
            private long validUntil;
            private long issuedAt;

            /** Server-side issuance time for the expected challenge, never supplied by the client. */
            public Builder issuedAtMillis(long value) { issuedAt = value; return this; }

            /** All suspended/revoked serials from an authenticated Android attestation status snapshot. */
            public Builder revocations(Set<BigInteger> serials, long expiresAtMillis) {
                blocked = new LinkedHashSet<>(serials);
                validUntil = expiresAtMillis;
                return this;
            }

            /** SHA-256 of the DER-encoded root certificate, hex encoded. Multiple pins allowed. */
            public Builder addTrustedRootFingerprint(String sha256Hex) {
                if (sha256Hex == null || !sha256Hex.matches("[0-9a-fA-F]{64}")) {
                    throw new IllegalArgumentException("Root fingerprint must be 64 hex characters");
                }
                this.trustedRootFingerprintsSha256.add(sha256Hex.toLowerCase(java.util.Locale.ROOT));
                return this;
            }

            public Builder expectedPackageName(String value) {
                this.expectedPackageName = value;
                return this;
            }

            /** SHA-256 of the app signing certificate DER, hex encoded. */
            public Builder addExpectedSignatureDigest(String sha256Hex) {
                if (sha256Hex == null || !sha256Hex.matches("[0-9a-fA-F]{64}")) {
                    throw new IllegalArgumentException("Signature digest must be 64 hex characters");
                }
                this.expectedSignatureDigestSha256.add(sha256Hex.toLowerCase(java.util.Locale.ROOT));
                return this;
            }

            public Builder maxAgeMillis(long value) {
                if (value <= 0) {
                    throw new IllegalArgumentException("maxAgeMillis must be positive");
                }
                this.maxAgeMillis = value;
                return this;
            }

            public Builder minimumSecurityLevel(KeySecurityLevel level) {
                this.minimumSecurityLevel = level;
                return this;
            }

            public Builder requireStrongBox(boolean value) {
                this.requireStrongBox = value;
                return this;
            }

            public Builder expectedKeyPurpose(int value) {
                this.expectedKeyPurpose = value;
                return this;
            }

            public Builder replayCache(AttestationReplayCache value) {
                this.replayCache = value;
                return this;
            }

            public Builder verifyKeyPublicKey(boolean value) {
                if (!value) throw new IllegalArgumentException("Leaf binding is mandatory");
                return this;
            }

            public Policy build() {
                if (replayCache instanceof InMemoryAttestationReplayCache
                        && !((InMemoryAttestationReplayCache) replayCache).covers(maxAgeMillis)) {
                    throw new IllegalArgumentException("Replay retention shorter than challenge lifetime");
                }
                if (issuedAt <= 0 || blocked == null || validUntil <= 0 || replayCache == null
                        || expectedSignatureDigestSha256.isEmpty() || maxAgeMillis > 300_000L
                        || expectedKeyPurpose != 2 || (minimumSecurityLevel != KeySecurityLevel.TRUSTED_ENVIRONMENT
                        && minimumSecurityLevel != KeySecurityLevel.STRONG_BOX)) {
                    throw new IllegalArgumentException("Incomplete signing attestation policy");
                }
                if (trustedRootFingerprintsSha256.isEmpty()) {
                    throw new IllegalArgumentException("At least one trusted root pin is required");
                }
                if (expectedPackageName == null || expectedPackageName.isEmpty()) {
                    throw new IllegalArgumentException("Expected package name is required");
                }
                return new Policy(this);
            }
        }
    }

    public static final class Result {
        private final boolean verified;
        private final Reason reason;
        private final KeySecurityLevel attestationSecurityLevel;
        private final String detail;

        private Result(boolean verified, Reason reason, KeySecurityLevel level, String detail) {
            this.verified = verified;
            this.reason = reason;
            this.attestationSecurityLevel = level;
            this.detail = detail;
        }

        static Result ok(KeySecurityLevel level) {
            return new Result(true, Reason.OK, level, "attestation verified");
        }

        static Result fail(Reason reason, String detail) {
            return new Result(false, reason, KeySecurityLevel.UNKNOWN, detail);
        }

        public boolean verified() { return verified; }
        public Reason reason() { return reason; }
        public KeySecurityLevel attestationSecurityLevel() { return attestationSecurityLevel; }
        public String detail() { return detail; }

        @Override
        public String toString() {
            return "AttestationResult{verified=" + verified + ", reason=" + reason
                    + ", level=" + attestationSecurityLevel + '}';
        }
    }

    public Result verify(AttestationProof proof, byte[] expectedChallenge, Policy policy) {
        if (proof == null || policy == null || expectedChallenge == null
                || expectedChallenge.length < 16 || expectedChallenge.length > 128) {
            return Result.fail(Reason.POLICY_REJECTED, "missing proof, policy or challenge");
        }
        long now = System.currentTimeMillis();
        try {
            if (!MessageDigest.isEqual(proof.challenge(), expectedChallenge)) {
                return Result.fail(Reason.CHALLENGE_MISMATCH, "challenge mismatch");
            }
            if (now < policy.issuedAt || now - policy.issuedAt > policy.maxAgeMillis) {
                return Result.fail(Reason.STALE_PROOF, "proof outside freshness window");
            }
            if (now >= policy.validUntil) {
                return Result.fail(Reason.POLICY_REJECTED, "expired revocation snapshot");
            }

            java.util.List<byte[]> encodedChain = proof.certificateChainDer();
            if (encodedChain.size() < 2 || encodedChain.size() > 16) {
                return Result.fail(Reason.INVALID_CHAIN, "certificate chain missing or too long");
            }
            X509Certificate[] chain = new X509Certificate[encodedChain.size()];
            CertificateFactory factory = CertificateFactory.getInstance("X.509");
            for (int i = 0; i < chain.length; i++) {
                byte[] der = encodedChain.get(i);
                if (der.length > 65536) return Result.fail(Reason.INVALID_CHAIN, "certificate too large");
                chain[i] = (X509Certificate) factory.generateCertificate(new ByteArrayInputStream(der));
                if (!Arrays.equals(der, chain[i].getEncoded()) || policy.blocked.contains(chain[i].getSerialNumber())
                        || (i > 0 && chain[i].getExtensionValue(AttestationExtensionParser.OID) != null)) {
                    return Result.fail(Reason.INVALID_CHAIN, "invalid, revoked or ambiguous chain");
                }
                chain[i].checkValidity(new Date(now));
            }

            byte[] rootFingerprint = MessageDigest.getInstance("SHA-256")
                    .digest(chain[chain.length - 1].getEncoded());
            boolean trusted = false;
            for (String pin : policy.trustedRootFingerprintsSha256) {
                byte[] expected = hexToBytes(pin);
                if (expected.length == rootFingerprint.length
                        && MessageDigest.isEqual(expected, rootFingerprint)) {
                    trusted = true;
                    break;
                }
            }
            if (!trusted) {
                return Result.fail(Reason.UNTRUSTED_ROOT, "root certificate is not pinned");
            }

            X509Certificate root = chain[chain.length - 1];
            if (root.getBasicConstraints() < 0 || chain[0].getBasicConstraints() >= 0
                    || !(chain[0].getPublicKey() instanceof ECPublicKey)
                    || ((ECPublicKey) chain[0].getPublicKey()).getParams().getOrder().bitLength() != 256) {
                return Result.fail(Reason.INVALID_CHAIN, "invalid signing chain");
            }
            PKIXParameters validation = new PKIXParameters(Collections.singleton(new TrustAnchor(root, null)));
            // Android publishes a serial status list rather than a PKIX CRL/OCSP endpoint.
            // Every certificate, including the anchor, was checked against that mandatory snapshot.
            validation.setRevocationEnabled(false);
            validation.setDate(new Date(now));
            CertPathValidator.getInstance("PKIX").validate(factory.generateCertPath(
                    Arrays.asList(chain).subList(0, chain.length - 1)), validation);
            byte[] leafKey = chain[0].getPublicKey().getEncoded();
            if (leafKey == null || !MessageDigest.isEqual(leafKey, proof.keyPublicKeyDer())) {
                return Result.fail(Reason.KEY_MISMATCH, "proof key does not match leaf certificate");
            }

            byte[] extension = AttestationExtensionParser.extensionBytes(chain[0]);
            if (extension == null) {
                return Result.fail(Reason.INVALID_EXTENSION, "attestation extension missing");
            }
            AttestationExtensionParser.Parsed parsed = AttestationExtensionParser.parse(extension);
            if (!MessageDigest.isEqual(parsed.challenge(), expectedChallenge)) {
                return Result.fail(Reason.CHALLENGE_MISMATCH, "attestation challenge mismatch");
            }

            KeySecurityLevel attestationLevel = parsed.attestationSecurityLevel();
            KeySecurityLevel keyMintLevel = parsed.keyMintSecurityLevel();
            KeySecurityLevel effective = keyMintLevel.isStrongerThan(attestationLevel)
                    ? attestationLevel : keyMintLevel;
            if (!parsed.hardwareGenerated() || !meetsMinimum(effective, policy)) {
                return Result.fail(Reason.SECURITY_LEVEL_TOO_LOW,
                        "attested level " + effective + " below policy");
            }
            if (policy.expectedKeyPurpose >= 0
                    && !parsed.purposes().contains(policy.expectedKeyPurpose)) {
                return Result.fail(Reason.PURPOSE_MISMATCH, "key purpose not attested");
            }

            AttestationExtensionParser.ApplicationId appId = parsed.applicationId();
            if (appId == null || appId.packageName() == null) {
                return Result.fail(Reason.INVALID_EXTENSION, "attestation application id missing");
            }
            if (!policy.expectedPackageName.equals(appId.packageName())) {
                return Result.fail(Reason.PACKAGE_MISMATCH, "package name mismatch");
            }
            if (appId.signatureDigests().isEmpty()) return Result.fail(Reason.SIGNATURE_MISMATCH, "missing signer");
            for (byte[] digest : appId.signatureDigests()) {
                if (!policy.expectedSignatureDigestSha256.contains(bytesToHex(digest))) {
                    return Result.fail(Reason.SIGNATURE_MISMATCH, "signing identity mismatch");
                }
            }
            long accepted = System.currentTimeMillis();
            if (accepted < policy.issuedAt || accepted - policy.issuedAt > policy.maxAgeMillis
                    || accepted >= policy.validUntil) return Result.fail(Reason.STALE_PROOF, "expired");
            if (policy.replayCache.isReplay(proof.challenge(), accepted)) {
                return Result.fail(Reason.REPLAY, "challenge already used");
            }
            return Result.ok(effective);
        } catch (RuntimeException | java.security.GeneralSecurityException e) {
            // Detail contains only the exception class — never certificate or key bytes.
            return Result.fail(Reason.MALFORMED_PROOF, e.getClass().getSimpleName());
        }
    }

    private static boolean meetsMinimum(KeySecurityLevel actual, Policy policy) {
        if (policy.requireStrongBox) {
            return actual == KeySecurityLevel.STRONG_BOX;
        }
        switch (policy.minimumSecurityLevel) {
            case STRONG_BOX:
                return actual == KeySecurityLevel.STRONG_BOX;
            case TRUSTED_ENVIRONMENT:
                return actual == KeySecurityLevel.TRUSTED_ENVIRONMENT
                        || actual == KeySecurityLevel.STRONG_BOX;
            default:
                return false;
        }
    }

    private static String bytesToHex(byte[] bytes) {
        char[] out = new char[bytes.length * 2];
        final char[] digits = "0123456789abcdef".toCharArray();
        for (int i = 0; i < bytes.length; i++) {
            int v = bytes[i] & 0xff;
            out[i * 2] = digits[v >>> 4];
            out[i * 2 + 1] = digits[v & 0x0f];
        }
        return new String(out);
    }

    private static byte[] hexToBytes(String hex) {
        if (hex.length() % 2 != 0) {
            throw new IllegalArgumentException("Odd-length hex");
        }
        byte[] out = new byte[hex.length() / 2];
        for (int i = 0; i < out.length; i++) {
            int hi = Character.digit(hex.charAt(i * 2), 16);
            int lo = Character.digit(hex.charAt(i * 2 + 1), 16);
            if (hi < 0 || lo < 0) {
                throw new IllegalArgumentException("Invalid hex");
            }
            out[i] = (byte) ((hi << 4) | lo);
        }
        return out;
    }
}
