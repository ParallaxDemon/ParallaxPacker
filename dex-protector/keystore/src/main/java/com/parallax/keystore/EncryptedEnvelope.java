package com.parallax.keystore;

import com.parallax.keystore.util.Base64Url;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

/**
 * Self-describing AES-GCM output. Carries only a public IV, the key version and the ciphertext;
 * it never carries key material. The header is cryptographically bound as GCM AAD so an attacker
 * cannot swap ciphertext between keys, versions or identities.
 */
public final class EncryptedEnvelope {
    private static final int MAGIC = 0x44505445; // "DPTE"
    private static final int FORMAT_VERSION = 1;
    private static final int MAX_NAME_BYTES = 1024;
    private static final int MAX_IV_BYTES = 12;
    private static final int MAX_CIPHERTEXT_BYTES = 64 * 1024 * 1024;

    private final String logicalName;
    private final int keyVersion;
    private final byte[] iv;
    private final byte[] ciphertext;

    public EncryptedEnvelope(String logicalName, int keyVersion, byte[] iv, byte[] ciphertext) {
        validateName(logicalName);
        if (iv == null || iv.length != MAX_IV_BYTES || ciphertext == null
                || ciphertext.length < 16 || ciphertext.length > MAX_CIPHERTEXT_BYTES) {
            throw new IllegalArgumentException("Invalid AES-GCM parameters");
        }
        if (keyVersion <= 0) {
            throw new IllegalArgumentException("keyVersion must be positive");
        }
        this.logicalName = logicalName;
        this.keyVersion = keyVersion;
        this.iv = iv.clone();
        this.ciphertext = ciphertext.clone();
    }

    static void validateName(String name) {
        if (name == null || name.isEmpty() || name.length() > 120
                || !name.equals(new String(name.getBytes(StandardCharsets.UTF_8), StandardCharsets.UTF_8))) {
            throw new IllegalArgumentException("Invalid key name");
        }
        for (int i = 0; i < name.length(); i++) {
            if (Character.isISOControl(name.charAt(i))) throw new IllegalArgumentException("Control character");
        }
    }

    public String logicalName() { return logicalName; }
    public int keyVersion() { return keyVersion; }
    public byte[] iv() { return iv.clone(); }
    public byte[] ciphertext() { return ciphertext.clone(); }

    public byte[] encode() {
        byte[] name = logicalName.getBytes(StandardCharsets.UTF_8);
        if (name.length > MAX_NAME_BYTES || iv.length > MAX_IV_BYTES
                || ciphertext.length > MAX_CIPHERTEXT_BYTES) {
            throw new IllegalArgumentException("Envelope field too large");
        }
        ByteBuffer buf = ByteBuffer.allocate(4 + 4 + 4 + name.length + 4 + 4 + iv.length + 4
                + ciphertext.length);
        buf.putInt(MAGIC);
        buf.putInt(FORMAT_VERSION);
        buf.putInt(name.length).put(name);
        buf.putInt(keyVersion);
        buf.putInt(iv.length).put(iv);
        buf.putInt(ciphertext.length).put(ciphertext);
        return buf.array();
    }

    public static EncryptedEnvelope decode(byte[] data) {
        if (data == null || data.length < 24) {
            throw new IllegalArgumentException("Truncated envelope");
        }
        ByteBuffer buf = ByteBuffer.wrap(data);
        if (buf.getInt() != MAGIC) {
            throw new IllegalArgumentException("Bad envelope magic");
        }
        if (buf.getInt() != FORMAT_VERSION) {
            throw new IllegalArgumentException("Unsupported envelope format");
        }
        int nameLen = readLength(buf, MAX_NAME_BYTES);
        byte[] name = new byte[nameLen];
        buf.get(name);
        String logicalName = new String(name, StandardCharsets.UTF_8);
        if (!Arrays.equals(name, logicalName.getBytes(StandardCharsets.UTF_8)) || buf.remaining() < 4) {
            throw new IllegalArgumentException("Invalid envelope header");
        }
        int version = buf.getInt();
        int ivLen = readLength(buf, MAX_IV_BYTES);
        byte[] iv = new byte[ivLen];
        buf.get(iv);
        int ctLen = readLength(buf, MAX_CIPHERTEXT_BYTES);
        if (ctLen != buf.remaining() || ctLen < 16 || ivLen != 12) {
            throw new IllegalArgumentException("Invalid ciphertext framing");
        }
        byte[] ct = new byte[ctLen];
        buf.get(ct);
        if (buf.hasRemaining()) {
            throw new IllegalArgumentException("Trailing envelope bytes");
        }
        return new EncryptedEnvelope(logicalName, version, iv, ct);
    }

    /** Header bound as AAD, plus the caller's AAD. This is what stops cross-key swapping. */
    public byte[] associatedData(byte[] callerAad) {
        return header(logicalName, keyVersion, iv, ciphertext.length, callerAad);
    }

    static byte[] header(String logicalName, int keyVersion, byte[] iv, int length, byte[] callerAad) {
        if (length < 16 || length > MAX_CIPHERTEXT_BYTES || iv == null || iv.length != 12
                || (callerAad != null && callerAad.length > 1024 * 1024)) {
            throw new IllegalArgumentException("Invalid envelope size");
        }
        if (callerAad == null) {
            callerAad = new byte[0];
        }
        byte[] name = logicalName.getBytes(StandardCharsets.UTF_8);
        ByteBuffer buf = ByteBuffer.allocate(4 + 4 + 4 + name.length + 4 + 4 + iv.length + 4
                + 4 + callerAad.length);
        buf.putInt(MAGIC);
        buf.putInt(FORMAT_VERSION);
        buf.putInt(name.length).put(name);
        buf.putInt(keyVersion);
        buf.putInt(iv.length).put(iv);
        buf.putInt(length);
        buf.putInt(callerAad.length).put(callerAad);
        return buf.array();
    }

    public String toBase64Url() {
        return Base64Url.encode(encode());
    }

    public static EncryptedEnvelope fromBase64Url(String text) {
        return decode(Base64Url.decode(text));
    }

    private static int readLength(ByteBuffer buf, int max) {
        if (buf.remaining() < 4) throw new IllegalArgumentException("Truncated field");
        int len = buf.getInt();
        if (len < 0 || len > max || len > buf.remaining()) {
            throw new IllegalArgumentException("Invalid envelope field length");
        }
        return len;
    }

    @Override
    public boolean equals(Object other) {
        if (!(other instanceof EncryptedEnvelope)) {
            return false;
        }
        EncryptedEnvelope o = (EncryptedEnvelope) other;
        return keyVersion == o.keyVersion && logicalName.equals(o.logicalName)
                && Arrays.equals(iv, o.iv) && Arrays.equals(ciphertext, o.ciphertext);
    }

    @Override
    public int hashCode() {
        int h = logicalName.hashCode() * 31 + keyVersion;
        h = h * 31 + Arrays.hashCode(iv);
        return h * 31 + Arrays.hashCode(ciphertext);
    }
}
