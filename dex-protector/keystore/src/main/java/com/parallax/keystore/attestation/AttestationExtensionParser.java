package com.parallax.keystore.attestation;

import com.parallax.keystore.KeySecurityLevel;

import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * Parses the Android key attestation extension (OID 1.3.6.1.4.1.11129.2.1.17).
 * Pure Java so the exact same parser runs in the client and in server-side verification.
 */
public final class AttestationExtensionParser {
    public static final String OID = "1.3.6.1.4.1.11129.2.1.17";
    private static final int TAG_PURPOSE = 1;
    private static final int TAG_ATTESTATION_APPLICATION_ID = 709;

    private AttestationExtensionParser() {}

    /** X509Extension wraps KeyDescription in one OCTET STRING. */
    public static byte[] extensionBytes(X509Certificate certificate) {
        byte[] raw = certificate.getExtensionValue(OID);
        if (raw == null) {
            return null;
        }
        DerReader wrapper = new DerReader(raw);
        byte[] inner = wrapper.readOctetString();
        if (wrapper.hasNext()) throw new IllegalArgumentException("Trailing extension data");
        return inner;
    }

    public static Parsed parse(byte[] sequenceBytes) {
        DerReader outer = new DerReader(sequenceBytes);
        DerReader top = outer.constructed(16);
        if (outer.hasNext()) throw new IllegalArgumentException("Trailing KeyDescription");
        int attestationVersion = top.readInt();
        KeySecurityLevel attestationLevel = mapLevel(top.readInt());
        int keyMintVersion = top.readInt();
        KeySecurityLevel keyMintLevel = mapLevel(top.readInt());
        byte[] challenge = top.readOctetString();
        top.readOctetString();

        DerReader softwareEnforced = top.constructed(16);
        DerReader teeEnforced = top.constructed(16);
        if (top.hasNext()) {
            throw new IllegalArgumentException("Unexpected trailing attestation fields");
        }

        ApplicationId appId = readAppId(softwareEnforced);
        boolean generated = hasGeneratedOrigin(new DerReader(teeEnforced));
        Set<Integer> purposes = readPurposes(teeEnforced);
        return new Parsed(attestationVersion, attestationLevel, keyMintVersion, keyMintLevel,
                challenge, purposes, appId, generated);
    }

    private static boolean hasGeneratedOrigin(DerReader authorizations) {
        boolean generated = false;
        while (authorizations.hasNext()) {
            DerReader.Tlv field = authorizations.next();
            if (field.tagClass == DerReader.CLASS_CONTEXT && field.tagNumber == 702) {
                DerReader origin = field.valueReader();
                if (!field.constructed || generated || origin.readInt() != 0 || origin.hasNext()) return false;
                generated = true;
            }
        }
        return generated;
    }

    private static KeySecurityLevel mapLevel(int value) {
        switch (value) {
            case 0:
                return KeySecurityLevel.SOFTWARE;
            case 1:
                return KeySecurityLevel.TRUSTED_ENVIRONMENT;
            case 2:
                return KeySecurityLevel.STRONG_BOX;
            default:
                return KeySecurityLevel.UNKNOWN;
        }
    }

    private static Set<Integer> readPurposes(DerReader authorizationList) {
        Set<Integer> purposes = new LinkedHashSet<>();
        while (authorizationList.hasNext()) {
            DerReader.Tlv tlv = authorizationList.next();
            if (tlv.tagClass != DerReader.CLASS_CONTEXT || tlv.tagNumber != TAG_PURPOSE) {
                continue;
            }
            DerReader wrapper = tlv.valueReader();
            DerReader values = wrapper.constructed(17);
            if (!tlv.constructed || !values.hasNext() || wrapper.hasNext() || !purposes.isEmpty())
                throw new IllegalArgumentException("Invalid purpose set");
            while (values.hasNext()) {
                purposes.add(values.readInt());
            }
        }
        return purposes;
    }

    private static ApplicationId readAppId(DerReader authorizationList) {
        while (authorizationList.hasNext()) {
            DerReader.Tlv tlv = authorizationList.next();
            if (tlv.tagClass != DerReader.CLASS_CONTEXT
                    || tlv.tagNumber != TAG_ATTESTATION_APPLICATION_ID) {
                continue;
            }
            DerReader wrapper = tlv.valueReader();
            DerReader encoded = new DerReader(wrapper.readOctetString());
            DerReader appIdSeq = encoded.constructed(16);
            if (!tlv.constructed || wrapper.hasNext() || encoded.hasNext()) throw new IllegalArgumentException();
            DerReader packageInfos = appIdSeq.constructed(17);
            String packageName = null;
            while (packageInfos.hasNext()) {
                DerReader info = packageInfos.constructed(16);
                if (info.peekTagNumber() != 4) {
                    throw new IllegalArgumentException("Bad attestation packageInfo");
                }
                String name = new String(info.readOctetString(),
                        java.nio.charset.StandardCharsets.UTF_8);
                info.readInteger();
                if (info.hasNext() || packageName != null) throw new IllegalArgumentException("Ambiguous package");
                packageName = name;
            }
            DerReader digests = appIdSeq.constructed(17);
            if (appIdSeq.hasNext()) throw new IllegalArgumentException();
            List<byte[]> signatureDigests = new ArrayList<>();
            while (digests.hasNext()) {
                signatureDigests.add(digests.readOctetString());
            }
            return new ApplicationId(packageName, signatureDigests);
        }
        return null;
    }

    public static final class ApplicationId {
        private final String packageName;
        private final List<byte[]> signatureDigests;

        private ApplicationId(String packageName, List<byte[]> signatureDigests) {
            this.packageName = packageName;
            this.signatureDigests = signatureDigests;
        }

        public String packageName() { return packageName; }

        public List<byte[]> signatureDigests() {
            List<byte[]> out = new ArrayList<>(signatureDigests.size());
            for (byte[] d : signatureDigests) {
                out.add(d.clone());
            }
            return Collections.unmodifiableList(out);
        }
    }

    public static final class Parsed {
        private final int attestationVersion;
        private final KeySecurityLevel attestationSecurityLevel;
        private final int keyMintVersion;
        private final KeySecurityLevel keyMintSecurityLevel;
        private final byte[] challenge;
        private final Set<Integer> purposes;
        private final ApplicationId applicationId;
        private final boolean generated;

        private Parsed(int attestationVersion, KeySecurityLevel attestationSecurityLevel,
                       int keyMintVersion, KeySecurityLevel keyMintSecurityLevel,
                       byte[] challenge, Set<Integer> purposes, ApplicationId applicationId, boolean generated) {
            this.attestationVersion = attestationVersion;
            this.attestationSecurityLevel = attestationSecurityLevel;
            this.keyMintVersion = keyMintVersion;
            this.keyMintSecurityLevel = keyMintSecurityLevel;
            this.challenge = challenge.clone();
            this.purposes = Collections.unmodifiableSet(purposes);
            this.applicationId = applicationId;
            this.generated = generated;
        }

        public int attestationVersion() { return attestationVersion; }
        public KeySecurityLevel attestationSecurityLevel() { return attestationSecurityLevel; }
        public int keyMintVersion() { return keyMintVersion; }
        public KeySecurityLevel keyMintSecurityLevel() { return keyMintSecurityLevel; }
        public byte[] challenge() { return challenge.clone(); }
        public Set<Integer> purposes() { return purposes; }
        public ApplicationId applicationId() { return applicationId; }
        public boolean hardwareGenerated() { return generated; }
    }
}
