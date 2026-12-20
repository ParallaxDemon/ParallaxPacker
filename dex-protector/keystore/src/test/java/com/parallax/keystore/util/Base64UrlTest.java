package com.parallax.keystore.util;

import org.junit.Test;

import java.util.Arrays;
import java.util.Random;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;

public class Base64UrlTest {
    @Test
    public void roundTripsEveryLength() {
        Random random = new Random(7);
        for (int length = 0; length < 64; length++) {
            byte[] data = new byte[length];
            random.nextBytes(data);
            assertArrayEquals(data, Base64Url.decode(Base64Url.encode(data)));
        }
    }

    @Test
    public void usesUrlSafeAlphabet() {
        assertEquals("_w", Base64Url.encode(new byte[] { (byte) 0xff }));
    }

    @Test(expected = IllegalArgumentException.class)
    public void rejectsInvalidLength() {
        Base64Url.decode("A");
    }

    @Test(expected = IllegalArgumentException.class)
    public void rejectsInvalidCharacter() {
        Base64Url.decode("AA+A");
    }

    @Test
    public void emptyRoundTrip() {
        assertTrueZero(Base64Url.decode(Base64Url.encode(new byte[0])));
    }

    private static void assertTrueZero(byte[] value) {
        assertArrayEquals(new byte[0], Arrays.copyOf(value, value.length));
    }
}
