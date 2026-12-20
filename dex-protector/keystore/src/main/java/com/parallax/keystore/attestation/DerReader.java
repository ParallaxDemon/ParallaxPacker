package com.parallax.keystore.attestation;

import java.math.BigInteger;
import java.util.Arrays;

/**
 * Minimal strict DER reader used to parse the Android key attestation extension on both the
 * device and the JVM server. Rejects indefinite lengths, over-long encodings and truncated data.
 */
public final class DerReader {
    public static final int CLASS_UNIVERSAL = 0x00;
    public static final int CLASS_APPLICATION = 0x40;
    public static final int CLASS_CONTEXT = 0x80;
    public static final int CLASS_PRIVATE = 0xC0;

    private final byte[] data;
    private final int end;
    private int pos;

    public DerReader(byte[] data) {
        this(data, 0, data == null ? 0 : data.length);
    }

    DerReader(DerReader source) {
        this(source.data, source.pos, source.end - source.pos);
    }

    public DerReader(byte[] data, int offset, int length) {
        if (data == null || offset < 0 || length < 0 || length > data.length - offset) {
            throw new IllegalArgumentException("Invalid DER buffer bounds");
        }
        this.data = data;
        this.pos = offset;
        this.end = offset + length;
    }

    public boolean hasNext() {
        return pos < end;
    }

    public int peekTagNumber() {
        int save = pos;
        int tag = readTlv().tagNumber;
        pos = save;
        return tag;
    }

    public Tlv next() {
        return readTlv();
    }

    DerReader constructed(int tag) {
        Tlv value = next();
        if (value.tagClass != CLASS_UNIVERSAL || value.tagNumber != tag || !value.constructed)
            throw new IllegalArgumentException("Unexpected DER tag");
        return value.valueReader();
    }

    /** Returns a reader over the contents of the next constructed TLV. */
    public DerReader enter() {
        Tlv tlv = readTlv();
        if (!tlv.constructed) {
            throw new IllegalArgumentException("Expected constructed DER element");
        }
        return new DerReader(tlv.value);
    }

    public void skip() {
        readTlv();
    }

    public byte[] readOctetString() {
        Tlv tlv = readTlv();
        if (tlv.tagClass != CLASS_UNIVERSAL || tlv.tagNumber != 4 || tlv.constructed) {
            throw new IllegalArgumentException("Expected DER OCTET STRING");
        }
        return tlv.value.clone();
    }

    public int readInt() {
        BigInteger n = readInteger();
        if (n.bitLength() > 31) throw new IllegalArgumentException("DER integer overflow");
        return n.intValue();
    }

    public BigInteger readInteger() {
        Tlv tlv = readTlv();
        if (tlv.tagClass != CLASS_UNIVERSAL || (tlv.tagNumber != 2 && tlv.tagNumber != 10)
                || tlv.value.length == 0 || tlv.constructed) {
            throw new IllegalArgumentException("Expected DER INTEGER/ENUMERATED");
        }
        return new BigInteger(tlv.value);
    }

    public boolean readBoolean() {
        Tlv tlv = readTlv();
        if (tlv.tagClass != CLASS_UNIVERSAL || tlv.tagNumber != 1 || tlv.value.length != 1) {
            throw new IllegalArgumentException("Expected DER BOOLEAN");
        }
        return tlv.value[0] != 0;
    }

    /** Returns the dotted OID string. */
    public String readOid() {
        Tlv tlv = readTlv();
        if (tlv.tagClass != CLASS_UNIVERSAL || tlv.tagNumber != 6 || tlv.value.length == 0) {
            throw new IllegalArgumentException("Expected DER OBJECT IDENTIFIER");
        }
        StringBuilder out = new StringBuilder();
        long first = 0;
        int i = 0;
        int b;
        do {
            b = tlv.value[i++] & 0xff;
            first = (first << 7) | (b & 0x7f);
        } while ((b & 0x80) != 0 && i < tlv.value.length);
        out.append(first < 40 ? 0 : first < 80 ? 1 : 2)
                .append('.').append(first < 40 ? first : first < 80 ? first - 40 : first - 80);
        while (i < tlv.value.length) {
            long value = 0;
            do {
                b = tlv.value[i++] & 0xff;
                value = (value << 7) | (b & 0x7f);
                if (value < 0) {
                    throw new IllegalArgumentException("DER OID component overflow");
                }
            } while ((b & 0x80) != 0 && i < tlv.value.length);
            out.append('.').append(value);
        }
        return out.toString();
    }

    private Tlv readTlv() {
        if (pos >= end) {
            throw new IllegalArgumentException("Truncated DER");
        }
        int identifier = data[pos++] & 0xff;
        int tagClass = identifier & 0xC0;
        boolean constructed = (identifier & 0x20) != 0;
        int tagNumber = identifier & 0x1F;
        if (tagNumber == 0x1F) {
            tagNumber = 0;
            int b;
            do {
                if (pos >= end) {
                    throw new IllegalArgumentException("Truncated DER high tag");
                }
                b = data[pos++] & 0xff;
                if (tagNumber > (Integer.MAX_VALUE >>> 7) || (tagNumber == 0 && b == 128))
                    throw new IllegalArgumentException("Invalid tag");
                tagNumber = (tagNumber << 7) | (b & 0x7F);
                if (tagNumber < 0) {
                    throw new IllegalArgumentException("DER tag overflow");
                }
            } while ((b & 0x80) != 0);
            if (tagNumber < 31) throw new IllegalArgumentException("Nonminimal tag");
        }
        if (pos >= end) {
            throw new IllegalArgumentException("Truncated DER length");
        }
        int length = data[pos++] & 0xff;
        if ((length & 0x80) != 0) {
            int count = length & 0x7F;
            if (count == 0 || count > 4) {
                throw new IllegalArgumentException("Unsupported DER length form");
            }
            if (count > end - pos || data[pos] == 0) {
                throw new IllegalArgumentException("Truncated DER length");
            }
            length = 0;
            for (int i = 0; i < count; i++) {
                length = (length << 8) | (data[pos++] & 0xff);
            }
            if (length < 128) {
                throw new IllegalArgumentException("DER length overflow");
            }
        }
        if (length > end - pos) {
            throw new IllegalArgumentException("DER value exceeds buffer");
        }
        byte[] value = Arrays.copyOfRange(data, pos, pos + length);
        pos += length;
        return new Tlv(tagClass, constructed, tagNumber, value);
    }

    public static final class Tlv {
        public final int tagClass;
        public final boolean constructed;
        public final int tagNumber;
        public final byte[] value;

        private Tlv(int tagClass, boolean constructed, int tagNumber, byte[] value) {
            this.tagClass = tagClass;
            this.constructed = constructed;
            this.tagNumber = tagNumber;
            this.value = value;
        }

        public DerReader valueReader() {
            return new DerReader(value);
        }
    }
}
