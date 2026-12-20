package com.parallax.keystore.attestation;

import com.parallax.keystore.KeySecurityLevel;
import com.parallax.keystore.attestation.ServerAttestationVerifier.Policy;
import com.parallax.keystore.attestation.ServerAttestationVerifier.Reason;

import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.junit.Before;
import org.junit.Test;

import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.Collections;
import java.util.Date;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertThrows;

/** Real signatures and PKIX paths under an ephemeral test CA, not a device trust claim. */
public class ServerAttestationVerifierTest {
    private final ServerAttestationVerifier verifier = new ServerAttestationVerifier();
    private final byte[] challenge = new byte[32];
    private final byte[] signer = new byte[32];
    private final long now = System.currentTimeMillis();
    private final X500Name issuer = new X500Name("CN=Test root");
    private KeyPair root;
    private KeyPair leaf;
    private byte[] anchor;
    private byte[] cert;
    private Policy.Builder policy;

    @Before public void setUp() throws Exception {
        Arrays.fill(challenge, (byte) 9);
        Arrays.fill(signer, (byte) 7);
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(256);
        root = generator.generateKeyPair();
        leaf = generator.generateKeyPair();
        anchor = certificate(true, 2, 2, now + 60000);
        cert = certificate(false, 2, 2, now + 60000);
        policy = base().addTrustedRootFingerprint(hex(MessageDigest.getInstance("SHA-256").digest(anchor)))
                .addExpectedSignatureDigest(hex(signer));
    }

    private Policy.Builder base() {
        return Policy.builder().expectedPackageName("test.app").issuedAtMillis(now)
                .replayCache(new InMemoryAttestationReplayCache(300000, 5))
                .revocations(Collections.emptySet(), now + 60000);
    }

    private byte[] certificate(boolean ca, int purpose, int level, long expiry) throws Exception {
        JcaX509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(issuer,
                BigInteger.valueOf(ca ? 1 : 2), new Date(now - 60000), new Date(expiry),
                ca ? issuer : new X500Name("CN=Device"), (ca ? root : leaf).getPublic());
        builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(ca));
        if (!ca) builder.addExtension(new ASN1ObjectIdentifier(AttestationExtensionParser.OID), false,
                DerFixtures.attestationExtension(challenge, "test.app", signer, purpose, level));
        return builder.build(new JcaContentSignerBuilder("SHA256withECDSA").build(root.getPrivate())).getEncoded();
    }

    private String hex(byte[] data) {
        StringBuilder result = new StringBuilder();
        for (byte b : data) result.append(String.format("%02x", b));
        return result.toString();
    }

    private AttestationProof proof(byte[] key) {
        return new AttestationProof(now, challenge, ClientAttestor.newNonce(), "name", "ignored",
                KeySecurityLevel.SOFTWARE, 1, key, Arrays.asList(cert, anchor));
    }

    private Reason check() {
        return verifier.verify(proof(leaf.getPublic().getEncoded()), challenge, policy.build()).reason();
    }

    @Test public void acceptsSignedExtensionIgnoresClaimsAndRejectsFreshNonceReplay() {
        policy.requireStrongBox(true);
        assertEquals(Reason.OK, check());
        assertEquals(Reason.REPLAY, check());
    }

    @Test public void rejectsWrongSignedChallenge() {
        challenge[0]++;
        assertEquals(Reason.CHALLENGE_MISMATCH, check());
    }

    @Test public void rejectsUnpinnedRoot() {
        policy = base().addTrustedRootFingerprint(hex(new byte[32])).addExpectedSignatureDigest(hex(signer));
        assertEquals(Reason.UNTRUSTED_ROOT, check());
    }

    @Test public void rejectsStaleServerChallengeEvenWithFreshClientTimestamp() {
        policy.issuedAtMillis(now - 310000);
        assertEquals(Reason.STALE_PROOF, check());
    }

    @Test public void rejectsWrongHardwarePurpose() throws Exception {
        cert = certificate(false, 3, 2, now + 60000);
        assertEquals(Reason.PURPOSE_MISMATCH, check());
    }

    @Test public void rejectsOtherPackage() {
        policy.expectedPackageName("other");
        assertEquals(Reason.PACKAGE_MISMATCH, check());
    }

    @Test public void rejectsWrongSigner() throws Exception {
        signer[0]++;
        cert = certificate(false, 2, 2, now + 60000);
        assertEquals(Reason.SIGNATURE_MISMATCH, check());
    }

    @Test public void rejectsTeeForStrongBox() throws Exception {
        cert = certificate(false, 2, 1, now + 60000);
        policy.requireStrongBox(true);
        assertEquals(Reason.SECURITY_LEVEL_TOO_LOW, check());
    }

    @Test public void rejectsMissingAndMismatchedKeys() {
        for (byte[] key : new byte[][] { new byte[0], root.getPublic().getEncoded() })
            assertEquals(Reason.KEY_MISMATCH, verifier.verify(proof(key), challenge, policy.build()).reason());
    }

    @Test public void rejectsBrokenChain() {
        cert[cert.length - 1] ^= 1;
        assertEquals(Reason.MALFORMED_PROOF, check());
    }

    @Test public void rejectsExpiredCertificate() throws Exception {
        cert = certificate(false, 2, 2, now - 10000);
        assertEquals(Reason.MALFORMED_PROOF, check());
    }

    @Test public void rejectsRevokedAndOutdatedStatus() {
        policy.revocations(Collections.singleton(BigInteger.valueOf(2)), now + 5000);
        assertEquals(Reason.INVALID_CHAIN, check());
        policy.revocations(Collections.emptySet(), now);
        assertEquals(Reason.POLICY_REJECTED, check());
    }

    @Test public void rejectsIncompleteConfiguration() {
        assertThrows(IllegalArgumentException.class, () -> policy.replayCache(null).build());
        assertThrows(IllegalArgumentException.class, () ->
                policy.replayCache(new InMemoryAttestationReplayCache(1000, 1)).build());
    }

    @Test public void rejectsSoftwareKeyMint() throws Exception {
        cert = certificate(false, 2, 0, now + 60000);
        assertEquals(Reason.SECURITY_LEVEL_TOO_LOW, check());
    }
}
