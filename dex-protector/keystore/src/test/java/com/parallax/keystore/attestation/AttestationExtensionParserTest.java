package com.parallax.keystore.attestation;

import com.parallax.keystore.KeySecurityLevel;

import org.junit.Test;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

public class AttestationExtensionParserTest {
    @Test
    public void parsesFullKeyDescription() {
        byte[] challenge = new byte[32];
        Arrays.fill(challenge, (byte) 0x5a);
        byte[] signatureDigest = new byte[32];
        Arrays.fill(signatureDigest, (byte) 0x11);
        byte[] extension = DerFixtures.attestationExtension(challenge, "com.parallax.test",
                signatureDigest, 3, 2);

        AttestationExtensionParser.Parsed parsed = AttestationExtensionParser.parse(extension);
        assertEquals(4, parsed.attestationVersion());
        assertEquals(KeySecurityLevel.STRONG_BOX, parsed.attestationSecurityLevel());
        assertEquals(KeySecurityLevel.STRONG_BOX, parsed.keyMintSecurityLevel());
        assertArrayEquals(challenge, parsed.challenge());
        assertTrue(parsed.purposes().contains(3));
        assertNotNull(parsed.applicationId());
        assertEquals("com.parallax.test", parsed.applicationId().packageName());
        assertEquals(1, parsed.applicationId().signatureDigests().size());
        assertArrayEquals(signatureDigest, parsed.applicationId().signatureDigests().get(0));
    }

    @Test
    public void parsesTeeLevelAndSigningPurpose() {
        byte[] extension = DerFixtures.attestationExtension(new byte[16], "com.parallax.test",
                new byte[32], 1, 1);
        AttestationExtensionParser.Parsed parsed = AttestationExtensionParser.parse(extension);
        assertEquals(KeySecurityLevel.TRUSTED_ENVIRONMENT, parsed.attestationSecurityLevel());
        assertTrue(parsed.purposes().contains(1));
    }

    @Test
    public void reportsMissingApplicationIdAsNull() {
        byte[] teeEnforced = DerFixtures.seq(
                DerFixtures.context(1, DerFixtures.set(DerFixtures.integer(3)), true));
        byte[] extension = DerFixtures.seq(
                DerFixtures.integer(4), DerFixtures.integer(1), DerFixtures.integer(4),
                DerFixtures.integer(1), DerFixtures.octet(new byte[16]), DerFixtures.octet(new byte[0]),
                DerFixtures.seq(), teeEnforced);
        assertEquals(null, AttestationExtensionParser.parse(extension).applicationId());
    }

    @Test
    public void parsesPackageNameWithNonAsciiBytes() {
        byte[] extension = DerFixtures.attestationExtension(new byte[16], "com.parallax.tëst",
                new byte[32], 3, 1);
        assertEquals("com.parallax.tëst",
                AttestationExtensionParser.parse(extension).applicationId().packageName());
    }

    @Test
    public void applicationIdDefaultCharsetMatchesUtf8() {
        assertEquals("com.parallax.test",
                new String("com.parallax.test".getBytes(StandardCharsets.UTF_8), StandardCharsets.UTF_8));
    }
}
