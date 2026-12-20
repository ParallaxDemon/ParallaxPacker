package com.parallax.keystore;

import org.junit.Test;

import java.util.Arrays;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotEquals;
import static org.junit.Assert.assertThrows;

public class EncryptedEnvelopeTest {
    @Test public void rejectsTruncationAtEveryOffsetAndInvalidParameters() {
        byte[] encoded = new EncryptedEnvelope("x", 1, new byte[12], new byte[16]).encode();
        for (int i = 0; i < encoded.length; i++) {
            byte[] truncated = Arrays.copyOf(encoded, i);
            assertThrows(IllegalArgumentException.class, () -> EncryptedEnvelope.decode(truncated));
        }
        assertThrows(IllegalArgumentException.class, () -> new EncryptedEnvelope("x", 1, new byte[13], new byte[16]));
        assertThrows(IllegalArgumentException.class, () -> new EncryptedEnvelope("x", 1, new byte[12], new byte[15]));
        encoded[12] = (byte) 0xff;
        assertThrows(IllegalArgumentException.class, () -> EncryptedEnvelope.decode(encoded));
    }
    @Test
    public void roundTripsBinaryFields() {
        EncryptedEnvelope envelope = new EncryptedEnvelope("session.key", 3,
                new byte[] { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12 },
                new byte[21]);
        EncryptedEnvelope decoded = EncryptedEnvelope.decode(envelope.encode());
        assertEquals(envelope, decoded);
        assertEquals("session.key", decoded.logicalName());
        assertEquals(3, decoded.keyVersion());
        assertArrayEquals(envelope.iv(), decoded.iv());
        assertArrayEquals(envelope.ciphertext(), decoded.ciphertext());
    }

    @Test
    public void base64UrlRoundTrip() {
        EncryptedEnvelope envelope = new EncryptedEnvelope("a/b", 1, new byte[12], new byte[28]);
        assertEquals(envelope, EncryptedEnvelope.fromBase64Url(envelope.toBase64Url()));
    }

    @Test
    public void aadBindsEveryPublicField() {
        EncryptedEnvelope a = new EncryptedEnvelope("one", 1, new byte[12], new byte[16]);
        EncryptedEnvelope b = new EncryptedEnvelope("two", 1, new byte[12], new byte[16]);
        EncryptedEnvelope c = new EncryptedEnvelope("one", 2, new byte[12], new byte[16]);
        EncryptedEnvelope d = new EncryptedEnvelope("one", 1, new byte[12], new byte[17]);
        assertNotEquals(Arrays.toString(a.associatedData(null)), Arrays.toString(b.associatedData(null)));
        assertNotEquals(Arrays.toString(a.associatedData(null)), Arrays.toString(c.associatedData(null)));
        assertNotEquals(Arrays.toString(a.associatedData(null)), Arrays.toString(d.associatedData(null)));
        assertNotEquals(Arrays.toString(a.associatedData(null)),
                Arrays.toString(a.associatedData(new byte[] { 1 })));
    }

    @Test(expected = IllegalArgumentException.class)
    public void rejectsTrailingBytes() {
        byte[] encoded = new EncryptedEnvelope("x", 1, new byte[12], new byte[16]).encode();
        EncryptedEnvelope.decode(Arrays.copyOf(encoded, encoded.length + 1));
    }

    @Test(expected = IllegalArgumentException.class)
    public void rejectsCorruptedMagic() {
        byte[] encoded = new EncryptedEnvelope("x", 1, new byte[12], new byte[16]).encode();
        encoded[0] = 0;
        EncryptedEnvelope.decode(encoded);
    }
}
