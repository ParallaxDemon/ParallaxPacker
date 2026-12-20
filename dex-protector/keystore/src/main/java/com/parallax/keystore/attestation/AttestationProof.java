package com.parallax.keystore.attestation;

import com.parallax.keystore.KeySecurityLevel;
import com.parallax.keystore.util.Base64Url;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

/**
 * Transport object for server-side key attestation verification.
 *
 * <p>Contains only public data: DER certificates, a public key, a server challenge, a client
 * nonce and descriptors. No private or secret key material is ever part of a proof.</p>
 */
public final class AttestationProof {
    private static final int MAGIC = 0x44505441; // "DPTA"
    private static final int FORMAT_VERSION = 1;
    private static final int MAX_FIELD = 1 << 20;
    private static final int MAX_CHAIN = 16;

    private final long createdAtMillis;
    private final byte[] challenge;
    private final byte[] nonce;
    private final String logicalName;
    private final String packageName;
    private final KeySecurityLevel claimedSecurityLevel;
    private final int keyPurpose;
    private final byte[] keyPublicKeyDer;
    private final List<byte[]> certificateChainDer;

    public AttestationProof(long createdAtMillis, byte[] challenge, byte[] nonce,
                            String logicalName, String packageName,
                            KeySecurityLevel claimedSecurityLevel, int keyPurpose,
                            byte[] keyPublicKeyDer, List<byte[]> certificateChainDer) {
        this.createdAtMillis = createdAtMillis;
        this.challenge = clone(challenge);
        this.nonce = clone(nonce);
        this.logicalName = logicalName == null ? "" : logicalName;
        this.packageName = packageName == null ? "" : packageName;
        this.claimedSecurityLevel = claimedSecurityLevel == null
                ? KeySecurityLevel.UNKNOWN : claimedSecurityLevel;
        this.keyPurpose = keyPurpose;
        this.keyPublicKeyDer = clone(keyPublicKeyDer);
        List<byte[]> chain = new ArrayList<>();
        if (certificateChainDer != null) {
            for (byte[] cert : certificateChainDer) {
                chain.add(clone(cert));
            }
        }
        this.certificateChainDer = Collections.unmodifiableList(chain);
    }

    public long createdAtMillis() { return createdAtMillis; }
    public byte[] challenge() { return challenge.clone(); }
    public byte[] nonce() { return nonce.clone(); }
    public String logicalName() { return logicalName; }
    public String packageName() { return packageName; }
    public KeySecurityLevel claimedSecurityLevel() { return claimedSecurityLevel; }
    public int keyPurpose() { return keyPurpose; }
    public byte[] keyPublicKeyDer() { return keyPublicKeyDer.clone(); }
    public List<byte[]> certificateChainDer() {
        List<byte[]> copy = new ArrayList<>();
        for (byte[] cert : certificateChainDer) copy.add(cert.clone());
        return Collections.unmodifiableList(copy);
    }

    public byte[] encode() {
        byte[] name = logicalName.getBytes(StandardCharsets.UTF_8);
        byte[] pkg = packageName.getBytes(StandardCharsets.UTF_8);
        if (challenge.length > MAX_FIELD || nonce.length > MAX_FIELD || name.length > MAX_FIELD
                || pkg.length > MAX_FIELD || keyPublicKeyDer.length > MAX_FIELD
                || certificateChainDer.size() > MAX_CHAIN) {
            throw new IllegalArgumentException("Attestation proof field too large");
        }
        int size = 4 + 4 + 8
                + 4 + challenge.length + 4 + nonce.length
                + 4 + name.length + 4 + pkg.length
                + 4 + 4 + 4 + keyPublicKeyDer.length + 4;
        for (byte[] cert : certificateChainDer) {
            if (cert.length > MAX_FIELD) throw new IllegalArgumentException("Certificate too large");
            size += 4 + cert.length;
        }
        ByteBuffer buf = ByteBuffer.allocate(size);
        buf.putInt(MAGIC).putInt(FORMAT_VERSION).putLong(createdAtMillis);
        putBytes(buf, challenge);
        putBytes(buf, nonce);
        putBytes(buf, name);
        putBytes(buf, pkg);
        buf.putInt(claimedSecurityLevel.ordinal()).putInt(keyPurpose);
        putBytes(buf, keyPublicKeyDer);
        buf.putInt(certificateChainDer.size());
        for (byte[] cert : certificateChainDer) {
            putBytes(buf, cert);
        }
        return buf.array();
    }

    public static AttestationProof decode(byte[] data) {
        if (data == null || data.length < 40) {
            throw new IllegalArgumentException("Truncated attestation proof");
        }
        ByteBuffer buf = ByteBuffer.wrap(data);
        if (buf.getInt() != MAGIC) {
            throw new IllegalArgumentException("Bad attestation proof magic");
        }
        if (buf.getInt() != FORMAT_VERSION) {
            throw new IllegalArgumentException("Unsupported attestation proof format");
        }
        long created = buf.getLong();
        byte[] challenge = getBytes(buf);
        byte[] nonce = getBytes(buf);
        String name = new String(getBytes(buf), StandardCharsets.UTF_8);
        String pkg = new String(getBytes(buf), StandardCharsets.UTF_8);
        if (buf.remaining() < 16) throw new IllegalArgumentException("Truncated key fields");
        int levelOrdinal = buf.getInt();
        int purpose = buf.getInt();
        byte[] publicKey = getBytes(buf);
        if (buf.remaining() < 4) throw new IllegalArgumentException("Missing chain size");
        int chainSize = buf.getInt();
        if (chainSize < 0 || chainSize > MAX_CHAIN) {
            throw new IllegalArgumentException("Invalid certificate chain length");
        }
        List<byte[]> chain = new ArrayList<>(chainSize);
        for (int i = 0; i < chainSize; i++) {
            chain.add(getBytes(buf));
        }
        if (buf.hasRemaining()) {
            throw new IllegalArgumentException("Trailing attestation proof bytes");
        }
        KeySecurityLevel[] levels = KeySecurityLevel.values();
        KeySecurityLevel level = levelOrdinal >= 0 && levelOrdinal < levels.length
                ? levels[levelOrdinal] : KeySecurityLevel.UNKNOWN;
        return new AttestationProof(created, challenge, nonce, name, pkg, level, purpose,
                publicKey, chain);
    }

    public String toBase64Url() {
        return Base64Url.encode(encode());
    }

    public static AttestationProof fromBase64Url(String text) {
        return decode(Base64Url.decode(text));
    }

    private static void putBytes(ByteBuffer buf, byte[] value) {
        buf.putInt(value.length).put(value);
    }

    private static byte[] getBytes(ByteBuffer buf) {
        if (buf.remaining() < 4) {
            throw new IllegalArgumentException("Truncated attestation proof field");
        }
        int length = buf.getInt();
        if (length < 0 || length > MAX_FIELD || length > buf.remaining()) {
            throw new IllegalArgumentException("Invalid attestation proof field length");
        }
        byte[] out = new byte[length];
        buf.get(out);
        return out;
    }

    private static byte[] clone(byte[] value) {
        return value == null ? new byte[0] : value.clone();
    }

    @Override
    public boolean equals(Object other) {
        if (!(other instanceof AttestationProof)) {
            return false;
        }
        AttestationProof o = (AttestationProof) other;
        if (createdAtMillis != o.createdAtMillis || keyPurpose != o.keyPurpose
                || !Arrays.equals(challenge, o.challenge) || !Arrays.equals(nonce, o.nonce)
                || !logicalName.equals(o.logicalName) || !packageName.equals(o.packageName)
                || claimedSecurityLevel != o.claimedSecurityLevel
                || !Arrays.equals(keyPublicKeyDer, o.keyPublicKeyDer)
                || certificateChainDer.size() != o.certificateChainDer.size()) {
            return false;
        }
        for (int i = 0; i < certificateChainDer.size(); i++) {
            if (!Arrays.equals(certificateChainDer.get(i), o.certificateChainDer.get(i))) {
                return false;
            }
        }
        return true;
    }

    @Override
    public int hashCode() {
        int h = logicalName.hashCode();
        h = h * 31 + packageName.hashCode();
        h = h * 31 + Arrays.hashCode(challenge);
        h = h * 31 + Arrays.hashCode(nonce);
        for (byte[] cert : certificateChainDer) h = h * 31 + Arrays.hashCode(cert);
        return h;
    }
}
