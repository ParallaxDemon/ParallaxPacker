package com.parallax.keystore.attestation;

import android.content.Context;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.Signature;
import android.content.pm.SigningInfo;
import android.os.Build;

import com.parallax.keystore.HardwareKeyManager;
import com.parallax.keystore.KeyRole;

import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.LinkedHashSet;
import java.util.Set;

/**
 * Client-side collector for key attestation. It only gathers public material.
 *
 * <p>Verification never happens here: the proof is sent to a backend that runs
 * {@link ServerAttestationVerifier}. The client's claimed security level in the proof is
 * informational only and is ignored by the verifier.</p>
 */
public final class ClientAttestor {
    private static final int CHALLENGE_BYTES = 32;
    private static final int NONCE_BYTES = 16;

    private ClientAttestor() {}

    /** Server-issued challenge. Must be single-use and at least 16 bytes. */
    public static byte[] newChallenge() {
        byte[] challenge = new byte[CHALLENGE_BYTES];
        new SecureRandom().nextBytes(challenge);
        return challenge;
    }

    /** Fresh client nonce so the server can reject replays of an otherwise valid proof. */
    public static byte[] newNonce() {
        byte[] nonce = new byte[NONCE_BYTES];
        new SecureRandom().nextBytes(nonce);
        return nonce;
    }

    /**
     * Builds an attestation proof for a managed key. Call after generating the key with
     * {@link HardwareKeyManager#generateKey(String, KeyRole, byte[])} using the same challenge.
     */
    @androidx.annotation.RequiresApi(23)
    public static AttestationProof collect(Context context, HardwareKeyManager manager,
                                           String logicalName, byte[] challenge,
                                           String expectedPackageName) {
        if (context == null || manager == null || logicalName == null || challenge == null
                || challenge.length < 16 || expectedPackageName == null) {
            throw new IllegalArgumentException("collect requires context, manager, name, challenge and package");
        }
        if (!expectedPackageName.equals(context.getPackageName())) throw new IllegalArgumentException("Package mismatch");
        return manager.proof(logicalName, challenge);
    }

    /**
     * Returns SHA-256 digests of the app's signing certificates, hex encoded. Pin these on the
     * server; they are public identifiers, not secrets.
     */
    public static Set<String> deviceSignatureDigestsSha256Hex(Context context, String packageName) {
        try {
            PackageManager pm = context.getPackageManager();
            Signature[] signatures;
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                PackageInfo info = pm.getPackageInfo(packageName,
                        PackageManager.GET_SIGNING_CERTIFICATES);
                SigningInfo signingInfo = info.signingInfo;
                signatures = signingInfo == null ? null : signingInfo.getApkContentsSigners();
            } else {
                PackageInfo info = pm.getPackageInfo(packageName, PackageManager.GET_SIGNATURES);
                signatures = info.signatures;
            }
            Set<String> out = new LinkedHashSet<>();
            if (signatures != null) {
                for (Signature signature : signatures) {
                    byte[] digest = MessageDigest.getInstance("SHA-256")
                            .digest(signature.toByteArray());
                    out.add(hex(digest));
                }
            }
            return out;
        } catch (Exception e) {
            throw new IllegalStateException("Could not read signing identity", e);
        }
    }

    private static String hex(byte[] bytes) {
        char[] out = new char[bytes.length * 2];
        final char[] digits = "0123456789abcdef".toCharArray();
        for (int i = 0; i < bytes.length; i++) {
            int v = bytes[i] & 0xff;
            out[i * 2] = digits[v >>> 4];
            out[i * 2 + 1] = digits[v & 0x0f];
        }
        return new String(out);
    }
}
