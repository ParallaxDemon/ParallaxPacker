package com.parallax.keystore.attestation;

import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;

/** Test-only DER encoder used to build attestation extension fixtures. */
final class DerFixtures {
    private DerFixtures() {}

    static byte[] tlv(byte[] tag, byte[] value) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(tag, 0, tag.length);
        writeLength(out, value.length);
        out.write(value, 0, value.length);
        return out.toByteArray();
    }

    static byte[] tag(int tagClass, boolean constructed, int number) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        int first = tagClass | (constructed ? 0x20 : 0);
        if (number < 31) {
            out.write(first | number);
            return out.toByteArray();
        }
        out.write(first | 0x1F);
        int shift = 28;
        boolean started = false;
        while (shift >= 0) {
            int part = (number >>> shift) & 0x7F;
            if (part != 0 || started || shift == 0) {
                started = true;
                out.write(part | (shift > 0 ? 0x80 : 0));
            }
            shift -= 7;
        }
        return out.toByteArray();
    }

    static byte[] context(int number, byte[] value, boolean constructed) {
        return tlv(tag(0x80, constructed, number), value);
    }

    static byte[] seq(byte[]... parts) {
        return tlv(new byte[] { 0x30 }, concat(parts));
    }

    static byte[] set(byte[]... parts) {
        return tlv(new byte[] { 0x31 }, concat(parts));
    }

    static byte[] octet(byte[] value) {
        return tlv(new byte[] { 0x04 }, value);
    }

    static byte[] integer(int value) {
        return tlv(new byte[] { 0x02 }, BigInteger.valueOf(value).toByteArray());
    }

    static byte[] concat(byte[]... parts) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (byte[] part : parts) {
            out.write(part, 0, part.length);
        }
        return out.toByteArray();
    }

    private static void writeLength(ByteArrayOutputStream out, int length) {
        if (length < 128) {
            out.write(length);
            return;
        }
        int bytes = 1;
        while ((length >>> (8 * bytes)) != 0 && bytes < 4) {
            bytes++;
        }
        out.write(0x80 | bytes);
        for (int i = bytes - 1; i >= 0; i--) {
            out.write((length >>> (8 * i)) & 0xff);
        }
    }

    /** Full KeyDescription SEQUENCE with app-id binding and explicit purposes. */
    static byte[] attestationExtension(byte[] challenge, String packageName, byte[] signatureDigest,
                                       int purpose, int securityLevel) {
        byte[] appId = seq(
                set(seq(octet(packageName.getBytes(StandardCharsets.UTF_8)), integer(1))),
                set(octet(signatureDigest)));
        byte[] teeEnforced = seq(context(1, set(integer(purpose)), true), context(702, integer(0), true));
        return seq(
                integer(4),
                tlv(new byte[]{10}, new byte[]{(byte) securityLevel}),
                integer(4),
                tlv(new byte[]{10}, new byte[]{(byte) securityLevel}),
                octet(challenge),
                octet(new byte[0]),
                seq(context(709, octet(appId), true)),
                teeEnforced);
    }
}
