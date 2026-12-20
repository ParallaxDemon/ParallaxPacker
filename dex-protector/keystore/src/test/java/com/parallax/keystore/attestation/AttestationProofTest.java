package com.parallax.keystore.attestation;

import com.parallax.keystore.KeySecurityLevel;

import org.junit.Test;

import java.util.Arrays;
import java.util.Collections;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;

public class AttestationProofTest {
    private static AttestationProof sample() {
        return new AttestationProof(123456789L,
                new byte[32], new byte[16], "workspace.key", "com.parallax.test",
                KeySecurityLevel.TRUSTED_ENVIRONMENT, 3, new byte[] { 1, 2, 3 },
                Arrays.asList(new byte[] { 4, 5 }, new byte[] { 6, 7, 8 }));
    }

    @Test
    public void roundTripsAllFields() {
        AttestationProof original = sample();
        AttestationProof decoded = AttestationProof.decode(original.encode());
        assertEquals(original, decoded);
        assertEquals(123456789L, decoded.createdAtMillis());
        assertArrayEquals(new byte[32], decoded.challenge());
        assertEquals("workspace.key", decoded.logicalName());
        assertEquals(KeySecurityLevel.TRUSTED_ENVIRONMENT, decoded.claimedSecurityLevel());
        assertEquals(2, decoded.certificateChainDer().size());
    }

    @Test
    public void base64UrlRoundTrip() {
        assertEquals(sample(), AttestationProof.fromBase64Url(sample().toBase64Url()));
    }

    @Test(expected = IllegalArgumentException.class)
    public void rejectsCorruptedChainLength() {
        byte[] encoded = sample().encode();
        // chain count is near the end: corrupt the last byte of the root certificate length prefix
        encoded[encoded.length - 4] = 0x7f;
        AttestationProof.decode(encoded);
    }

    @Test
    public void emptyChainIsAllowedButUseless() {
        AttestationProof proof = new AttestationProof(1L, new byte[16], new byte[16], "a", "b",
                KeySecurityLevel.SOFTWARE, 1, new byte[0], Collections.<byte[]>emptyList());
        assertEquals(0, AttestationProof.decode(proof.encode()).certificateChainDer().size());
    }
}
