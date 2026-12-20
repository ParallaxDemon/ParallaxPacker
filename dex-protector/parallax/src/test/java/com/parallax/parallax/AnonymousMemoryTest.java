package com.parallax.parallax;

import com.parallax.parallax.config.Const;

import org.junit.Assert;
import org.junit.Test;

import java.nio.charset.StandardCharsets;

/** Outer encryption layer used before the shell library enters the APK. */
public class AnonymousMemoryTest {

    @Test
    public void testShellLibraryXorKey() {
        Assert.assertArrayEquals("PARALLAX_ANON_V3".getBytes(StandardCharsets.US_ASCII),
                Const.SHELL_LIB_XOR_KEY);
    }

    @Test
    public void testXorRoundTrip() {
        byte[] data = {0x7f, 'E', 'L', 'F', 0x00, (byte) 0xff};
        byte[] original = data.clone();
        byte[] key = Const.SHELL_LIB_XOR_KEY;
        for (int i = 0; i < data.length; i++) {
            data[i] = (byte) (data[i] ^ key[i % key.length]);
        }
        Assert.assertFalse(java.util.Arrays.equals(data, original));
        for (int i = 0; i < data.length; i++) {
            data[i] = (byte) (data[i] ^ key[i % key.length]);
        }
        Assert.assertArrayEquals(original, data);
    }
}
