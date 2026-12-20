package com.parallax.keystore.attestation;

import org.junit.Test;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

public class DerReaderTest {
    @Test
    public void readsNestedSequence() {
        byte[] der = DerFixtures.seq(DerFixtures.integer(7), DerFixtures.octet(new byte[] { 9, 8 }));
        DerReader reader = new DerReader(der).enter();
        assertEquals(7, reader.readInt());
        assertArrayEquals(new byte[] { 9, 8 }, reader.readOctetString());
        assertFalse(reader.hasNext());
    }

    @Test
    public void readsHighTagNumber709() {
        byte[] der = DerFixtures.context(709, new byte[] { 1, 2 }, true);
        DerReader.Tlv tlv = new DerReader(der).next();
        assertEquals(709, tlv.tagNumber);
        assertEquals(DerReader.CLASS_CONTEXT, tlv.tagClass);
        assertTrue(tlv.constructed);
        assertArrayEquals(new byte[] { 1, 2 }, tlv.value);
    }

    @Test
    public void readsLongLength() {
        byte[] value = new byte[200];
        byte[] der = DerFixtures.octet(value);
        assertArrayEquals(value, new DerReader(der).readOctetString());
    }

    @Test(expected = IllegalArgumentException.class)
    public void rejectsTruncatedValue() {
        byte[] der = DerFixtures.octet(new byte[] { 1, 2, 3 });
        new DerReader(der, 0, der.length - 1).readOctetString();
    }

    @Test(expected = IllegalArgumentException.class)
    public void rejectsNonMinimalConstructedOctetString() {
        DerReader reader = new DerReader(DerFixtures.tlv(DerFixtures.tag(0, true, 4), new byte[] { 1 }));
        reader.readOctetString();
    }
}
