package com.parallax.keystore.util;

/**
 * Dependency-free Base64URL codec shared by the Android client and the pure-JVM verifier.
 * No Android APIs so the same bytes can be parsed on a server without android.jar.
 */
public final class Base64Url {
    private static final char[] ALPHABET =
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_".toCharArray();
    private static final int[] LOOKUP = new int[128];

    static {
        for (int i = 0; i < LOOKUP.length; i++) {
            LOOKUP[i] = -1;
        }
        for (int i = 0; i < ALPHABET.length; i++) {
            LOOKUP[ALPHABET[i]] = i;
        }
    }

    private Base64Url() {}

    public static String encode(byte[] data) {
        StringBuilder out = new StringBuilder((data.length * 4 + 2) / 3);
        int i = 0;
        while (i + 3 <= data.length) {
            int v = ((data[i] & 0xff) << 16) | ((data[i + 1] & 0xff) << 8) | (data[i + 2] & 0xff);
            out.append(ALPHABET[(v >>> 18) & 63]);
            out.append(ALPHABET[(v >>> 12) & 63]);
            out.append(ALPHABET[(v >>> 6) & 63]);
            out.append(ALPHABET[v & 63]);
            i += 3;
        }
        int rem = data.length - i;
        if (rem == 1) {
            int v = (data[i] & 0xff) << 16;
            out.append(ALPHABET[(v >>> 18) & 63]);
            out.append(ALPHABET[(v >>> 12) & 63]);
        } else if (rem == 2) {
            int v = ((data[i] & 0xff) << 16) | ((data[i + 1] & 0xff) << 8);
            out.append(ALPHABET[(v >>> 18) & 63]);
            out.append(ALPHABET[(v >>> 12) & 63]);
            out.append(ALPHABET[(v >>> 6) & 63]);
        }
        return out.toString();
    }

    public static byte[] decode(String text) {
        int len = text.length();
        if (len % 4 == 1) {
            throw new IllegalArgumentException("Invalid Base64URL length");
        }
        byte[] out = new byte[(len * 3) / 4];
        int oi = 0;
        int acc = 0;
        int bits = 0;
        for (int i = 0; i < len; i++) {
            char c = text.charAt(i);
            if (c >= 128 || LOOKUP[c] < 0) {
                throw new IllegalArgumentException("Invalid Base64URL character");
            }
            acc = (acc << 6) | LOOKUP[c];
            bits += 6;
            if (bits >= 8) {
                bits -= 8;
                out[oi++] = (byte) ((acc >>> bits) & 0xff);
            }
        }
        if (oi != out.length || (acc & ((1 << bits) - 1)) != 0) {
            throw new IllegalArgumentException("Invalid Base64URL padding");
        }
        return out;
    }
}
