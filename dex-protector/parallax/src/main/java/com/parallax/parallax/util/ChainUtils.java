package com.parallax.parallax.util;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.io.File;
import java.nio.file.Files;
import java.security.MessageDigest;
import java.util.Base64;

/**
 * ParallaxPacker cross-verification chain (v1).
 * Produces the same 152-byte PXCB block as orchestrator/parallax_chain.py and
 * the ARM64 stub verifier, from inside the DPT build tool.
 */
public final class ChainUtils {
    public static final int BLOCK_LEN = 152;
    private static final String SALT = "parallax-packer/chain-salt/v1";
    private static final String INFO = "parallax-packer/chain-key/v1";

    private ChainUtils() {}

    public static byte[] sha256(byte[] data) throws Exception {
        return MessageDigest.getInstance("SHA-256").digest(data);
    }

    private static byte[] hmac(byte[] key, byte[] data) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(key, "HmacSHA256"));
        return mac.doFinal(data);
    }

    /** HKDF-SHA256 with a single 32-byte output block. */
    public static byte[] deriveKey(byte[] buildKey, byte[] buildId) throws Exception {
        byte[] ikm = new byte[buildKey.length + buildId.length];
        System.arraycopy(buildKey, 0, ikm, 0, buildKey.length);
        System.arraycopy(buildId, 0, ikm, buildKey.length, buildId.length);
        byte[] prk = hmac(SALT.getBytes("UTF-8"), ikm);
        byte[] infoBlock = new byte[INFO.length() + 1];
        System.arraycopy(INFO.getBytes("UTF-8"), 0, infoBlock, 0, INFO.length());
        infoBlock[INFO.length()] = 0x01;
        return hmac(prk, infoBlock);
    }

    /** dex_digest = SHA256(SHA256(codeItem) || SHA256(dexZip)). */
    public static byte[] dexDigest(File codeItem, File dexZip) throws Exception {
        byte[] a = sha256(Files.readAllBytes(codeItem.toPath()));
        byte[] b = sha256(Files.readAllBytes(dexZip.toPath()));
        byte[] joined = new byte[64];
        System.arraycopy(a, 0, joined, 0, 32);
        System.arraycopy(b, 0, joined, 32, 32);
        return sha256(joined);
    }

    public static byte[] block(byte[] buildId, int flags, byte[] selfDigest,
                               byte[] dexDigest, byte[] soDigest, byte[] buildKey)
            throws Exception {
        if (buildId.length != 16 || selfDigest.length != 32 ||
                dexDigest.length != 32 || soDigest.length != 32)
            throw new IllegalArgumentException("invalid chain digest lengths");
        byte[] out = new byte[BLOCK_LEN];
        byte[] magic = {'P', 'X', 'C', 'B'};
        System.arraycopy(magic, 0, out, 0, 4);
        out[4] = 1;                       // version
        out[5] = (byte) flags;
        out[6] = 0;                       // block length, big endian
        out[7] = (byte) BLOCK_LEN;
        System.arraycopy(buildId, 0, out, 8, 16);
        System.arraycopy(selfDigest, 0, out, 24, 32);
        System.arraycopy(dexDigest, 0, out, 56, 32);
        System.arraycopy(soDigest, 0, out, 88, 32);
        byte[] prefix = new byte[120];
        System.arraycopy(out, 0, prefix, 0, 120);
        byte[] mac = hmac(deriveKey(buildKey, buildId), prefix);
        System.arraycopy(mac, 0, out, 120, 32);
        return out;
    }

    public static String blockToBase64(byte[] block) {
        return Base64.getEncoder().encodeToString(block);
    }
}
