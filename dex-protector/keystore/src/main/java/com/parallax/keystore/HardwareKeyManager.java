package com.parallax.keystore;

import android.app.KeyguardManager;
import android.content.Context;
import android.content.pm.PackageManager;
import android.os.Build;
import android.os.Looper;
import android.security.keystore.KeyExpiredException;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyInfo;
import android.security.keystore.KeyPermanentlyInvalidatedException;
import android.security.keystore.KeyProperties;
import android.security.keystore.StrongBoxUnavailableException;
import android.security.keystore.UserNotAuthenticatedException;

import androidx.annotation.RequiresApi;

import com.parallax.keystore.KeyMetadataStore.Entry;
import com.parallax.keystore.KeyMetadataStore.State;
import com.parallax.keystore.attestation.AttestationExtensionParser;
import com.parallax.keystore.attestation.AttestationProof;
import com.parallax.keystore.attestation.ClientAttestor;
import com.parallax.keystore.exceptions.HardwareUnavailableException;
import com.parallax.keystore.exceptions.KeyInvalidatedException;
import com.parallax.keystore.exceptions.KeyNotFoundException;
import com.parallax.keystore.exceptions.KeystoreSecurityException;
import com.parallax.keystore.exceptions.RecordException;
import com.parallax.keystore.exceptions.RecordException.Reason;
import java.io.File;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.Key;
import java.security.KeyFactory;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

import javax.crypto.BadPaddingException;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;

/** Synchronous worker-only API. Each operation holds one cross-process journal lock. */
@RequiresApi(23)
public final class HardwareKeyManager {
    private static final String PROVIDER = "AndroidKeyStore";
    private static final String GCM = "AES/GCM/NoPadding";
    private static final String ECDSA = "SHA256withECDSA";
    private final KeyPolicy policy;
    private final KeyMetadataStore metadata;
    private final Context app;
    private final KeyStore store;

    public HardwareKeyManager(Context context) { this(context, KeyPolicy.hardwareOnly()); }

    public HardwareKeyManager(Context context, KeyPolicy policy) {
        this(context, policy, createMetadata(context));
    }

    private static KeyMetadataStore createMetadata(Context context) {
        worker();
        return new KeyMetadataStore(context);
    }

    private static void worker() {
        if (Looper.myLooper() == Looper.getMainLooper()) {
            throw new IllegalStateException("Keystore requires a worker thread");
        }
    }

    public HardwareKeyManager(Context context, KeyPolicy policy, KeyMetadataStore metadata) {
        worker();
        if (context == null || policy == null || metadata == null) throw new IllegalArgumentException();
        this.policy = policy;
        this.metadata = metadata;
        app = context.getApplicationContext();
        try {
            store = KeyStore.getInstance(PROVIDER);
            store.load(null);
        } catch (Exception e) {
            throw failure(e);
        }
    }

    public static boolean isStrongBoxSupported(Context context) {
        return Build.VERSION.SDK_INT >= 28
                && context.getPackageManager().hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE);
    }

    public static boolean canVerifyHardwareLevel() { return Build.VERSION.SDK_INT >= 23; }
    public KeyPolicy policy() { return policy; }

    static KeystoreSecurityException failure(Exception error) {
        if (error instanceof KeystoreSecurityException) return (KeystoreSecurityException) error;
        if (error instanceof InterruptedException || error instanceof java.nio.channels.FileLockInterruptionException) {
            Thread.currentThread().interrupt();
            return new RecordException(Reason.INTERRUPTED);
        }
        if (error instanceof java.io.IOException || error instanceof android.system.ErrnoException)
            return new RecordException(Reason.STORAGE);
        if (error instanceof java.security.NoSuchAlgorithmException || error instanceof javax.crypto.NoSuchPaddingException)
            return new RecordException(Reason.UNSUPPORTED_ALGORITHM);
        Throwable cause = error;
        String detail = error.getClass().getSimpleName();
        for (int i = 0; i < 10 && cause != null; i++, cause = cause.getCause()) {
            if (cause instanceof KeyPermanentlyInvalidatedException || cause instanceof KeyExpiredException) {
                return new KeyInvalidatedException("Key invalidated");
            }
            if (cause instanceof UserNotAuthenticatedException) {
                return new RecordException(Reason.UNLOCK_REQUIRED);
            }
            if (cause instanceof BadPaddingException) return new RecordException(Reason.CORRUPT);
            if (Build.VERSION.SDK_INT >= 33 && cause instanceof android.security.KeyStoreException) {
                int code = ((android.security.KeyStoreException) cause).getNumericErrorCode();
                if (code == android.security.KeyStoreException.ERROR_ATTESTATION_KEYS_UNAVAILABLE) {
                    return new HardwareUnavailableException("Attestation provisioning unavailable");
                }
                detail += " (provider code " + code + ")";
            }
        }
        KeystoreSecurityException result = new KeystoreSecurityException("Keystore operation failed: " + detail);
        result.setStackTrace(error.getStackTrace());
        return result;
    }

    private <T> T run(String name, KeyMetadataStore.Operation<T> block) {
        worker();
        EncryptedEnvelope.validateName(name);
        try {
            if (policy.requireUnlockedDevice() && app.getSystemService(KeyguardManager.class).isDeviceLocked()) {
                throw new RecordException(Reason.UNLOCK_REQUIRED);
            }
            return metadata.locked(name, prefix(name), state -> {
                if (state.pending != 0) {
                    // Generation never published. Keep the previous version active.
                    delete(state, state.pending);
                    state.pending = 0;
                    state.save();
                }
                return block.run(state);
            });
        } catch (Exception e) {
            throw failure(e);
        }
    }

    // Keep the v1 alias derivation for existing ciphertext.
    static String prefix(String name) throws GeneralSecurityException {
        byte[] hash = MessageDigest.getInstance("SHA-256").digest(name.getBytes(StandardCharsets.UTF_8));
        StringBuilder result = new StringBuilder("dpt.");
        for (int i = 0; i < Math.min(name.length(), 48); i++) {
            char c = name.charAt(i);
            result.append(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
                    || c >= '0' && c <= '9' || c == '-' ? c : '_');
        }
        result.append('.');
        for (int i = 0; i < 8; i++) result.append(String.format(java.util.Locale.ROOT, "%02x", hash[i]));
        return result.append(".v").toString();
    }

    private static String alias(State state, int v) { return state.file.getName() + v; }

    private void delete(State state, int version) throws GeneralSecurityException {
        String alias = alias(state, version);
        store.deleteEntry(alias);
        if (store.containsAlias(alias)) throw new KeystoreSecurityException("Key deletion failed");
    }

    public ManagedKey generateKey(String name, KeyRole role) { return generateKey(name, role, null); }

    public ManagedKey generateKey(String name, KeyRole role, byte[] challenge) {
        validateRequest(role, challenge);
        return run(name, s -> generate(name, s, role, challenge == null ? null : challenge.clone()));
    }

    public ManagedKey getOrCreate(String name, KeyRole role) {
        if (role == null) throw new IllegalArgumentException("Missing role");
        return run(name, s -> {
            if (s.current != 0) return open(name, s, s.current, role).descriptor;
            validateRequest(role, null);
            return generate(name, s, role, null);
        });
    }

    public ManagedKey rotate(String name, KeyRole role) { return rotate(name, role, null); }

    public ManagedKey rotate(String name, KeyRole role, byte[] challenge) {
        validateRequest(role, challenge);
        return run(name, s -> {
            if (s.current == 0) throw new KeyNotFoundException("No key to rotate");
            return generate(name, s, role, challenge == null ? null : challenge.clone());
        });
    }

    private void validateRequest(KeyRole role, byte[] challenge) {
        if (role == null || (policy.requireAttestation() && challenge == null)
                || (challenge != null && (role != KeyRole.SIGNING || challenge.length < 16 || challenge.length > 128))) {
            throw new IllegalArgumentException("Attestation requires a signing key and 16-128 byte challenge");
        }
        if (challenge != null && Build.VERSION.SDK_INT < 24) throw new HardwareUnavailableException("Attestation requires API 24");
    }

    private ManagedKey generate(String name, State s, KeyRole role, byte[] challenge) throws Exception {
        if (s.current > 0 && s.entries.get(s.current).role != role) throw new KeystoreSecurityException("Role mismatch");
        boolean available = isStrongBoxSupported(app);
        if (policy.requireTee() && Build.VERSION.SDK_INT < 31)
            throw new HardwareUnavailableException("TEE level cannot be verified before API 31");
        if (policy.requireStrongBox() && (!available || Build.VERSION.SDK_INT < 31)) {
            throw new HardwareUnavailableException("StrongBox level cannot be verified");
        }
        if (policy.requireUnlockedDevice() && Build.VERSION.SDK_INT >= 31 && Build.VERSION.SDK_INT <= 34
                && !app.getSystemService(KeyguardManager.class).isDeviceSecure()) {
            throw new RecordException(Reason.UNLOCK_REQUIRED);
        }
        int v = s.current + 1;
        String alias = alias(s, v);
        if (s.entries.size() >= KeyMetadataStore.LIMIT || store.containsAlias(alias)) {
            throw new KeystoreSecurityException("Version unavailable; inspect metadata");
        }
        s.pending = v;
        s.save();
        Loaded loaded;
        try {
            boolean strong = available && (policy.preferStrongBox() || policy.requireStrongBox());
            try {
                create(alias, role, challenge, strong);
            } catch (RuntimeException error) {
                if (!strong || Build.VERSION.SDK_INT < 28 || !isUnavailable(error)) throw error;
                if (!policy.allowTeeFallback()) throw new HardwareUnavailableException("StrongBox unavailable");
                delete(s, v);
                create(alias, role, challenge, false);
            }
            loaded = inspect(name, alias, v, role, System.currentTimeMillis());
            if (challenge != null) checkChallenge(alias, challenge);
        } catch (Exception error) {
            delete(s, v);
            s.pending = 0;
            s.save();
            throw error;
        }
        ManagedKey key = loaded.descriptor;
        s.entries.put(v, new Entry(role, key.securityLevel(), key.createdAtMillis()));
        s.current = v;
        s.pending = 0;
        // Never delete on an ambiguous commit: rename may already have succeeded.
        s.save();
        return key;
    }

    @RequiresApi(28)
    private static boolean isUnavailable(RuntimeException error) {
        return error instanceof StrongBoxUnavailableException;
    }

    private void create(String alias, KeyRole role, byte[] challenge, boolean strong) throws GeneralSecurityException {
        KeyGenParameterSpec.Builder spec = new KeyGenParameterSpec.Builder(alias, purposes(role)).setKeySize(256);
        if (policy.requireUserAuthentication()) {
            spec.setUserAuthenticationRequired(true)
                    .setUserAuthenticationValidityDurationSeconds(policy.userAuthenticationValiditySeconds());
        }
        if (Build.VERSION.SDK_INT >= 24) {
            spec.setInvalidatedByBiometricEnrollment(policy.invalidateOnBiometricEnrollment());
            if (challenge != null) spec.setAttestationChallenge(challenge);
        }
        if (Build.VERSION.SDK_INT >= 28) {
            spec.setUnlockedDeviceRequired(policy.requireUnlockedDevice());
            if (strong) spec.setIsStrongBoxBacked(true);
        }
        if (role == KeyRole.AEAD) {
            KeyGenerator generator = KeyGenerator.getInstance("AES", PROVIDER);
            generator.init(spec.setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                    .setRandomizedEncryptionRequired(true).build());
            generator.generateKey();
        } else {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("EC", PROVIDER);
            generator.initialize(spec.setAlgorithmParameterSpec(new ECGenParameterSpec("secp256r1"))
                    .setDigests(KeyProperties.DIGEST_SHA256).build());
            generator.generateKeyPair();
        }
    }

    private static int purposes(KeyRole role) {
        return role == KeyRole.AEAD ? KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT
                : KeyProperties.PURPOSE_SIGN | KeyProperties.PURPOSE_VERIFY;
    }

    private static final class Loaded {
        final ManagedKey descriptor;
        final Key handle;
        Loaded(ManagedKey descriptor, Key handle) { this.descriptor = descriptor; this.handle = handle; }
    }

    private Loaded open(String name, State s, int v, KeyRole required) throws GeneralSecurityException {
        if (v > 0 && v <= s.retired) throw new KeyInvalidatedException("Retired version");
        Entry entry = s.entries.get(v);
        if (entry == null) throw new KeyNotFoundException("Unknown key version");
        if (required != null && entry.role != required) throw new KeystoreSecurityException("Wrong role");
        Loaded key = inspect(name, alias(s, v), v, entry.role, entry.created);
        KeySecurityLevel actual = key.descriptor.securityLevel();
        if (entry.level != actual && !(entry.level == KeySecurityLevel.HARDWARE_UNSPECIFIED && actual.isHardwareBacked())
                && !(actual == KeySecurityLevel.HARDWARE_UNSPECIFIED && entry.level.isHardwareBacked())) {
            throw new KeystoreSecurityException("Key backing changed");
        }
        if (policy.requireAttestation()) checkChallenge(alias(s, v), null);
        return key;
    }

    private Loaded inspect(String name, String alias, int v, KeyRole role, long created) throws GeneralSecurityException {
        Key key = load(alias);
        if (key == null) throw new KeyNotFoundException("Missing Keystore entry");
        if (!role.keyAlgorithm().equalsIgnoreCase(key.getAlgorithm()) || key.getEncoded() != null) {
            throw new KeystoreSecurityException("Unexpected key type or exportability");
        }
        KeyInfo info = key instanceof SecretKey
                ? (KeyInfo) SecretKeyFactory.getInstance("AES", PROVIDER).getKeySpec((SecretKey) key, KeyInfo.class)
                : KeyFactory.getInstance("EC", PROVIDER).getKeySpec(key, KeyInfo.class);
        if (info.getKeySize() != 256 || info.getOrigin() != KeyProperties.ORIGIN_GENERATED
                || (role == KeyRole.AEAD && (!Arrays.asList(info.getBlockModes()).contains(KeyProperties.BLOCK_MODE_GCM)
                || !Arrays.asList(info.getEncryptionPaddings()).contains(KeyProperties.ENCRYPTION_PADDING_NONE)))
                || (role == KeyRole.SIGNING && !Arrays.asList(info.getDigests()).contains(KeyProperties.DIGEST_SHA256))
                || info.getPurposes() != purposes(role)) {
            throw new KeystoreSecurityException("Key authorizations do not match policy");
        }
        KeySecurityLevel level = level(info);
        policy.verifyBacking(level);
        if (policy.requireUserAuthentication()) {
            policy.verifyAuthentication(info.isUserAuthenticationRequired(),
                    info.isUserAuthenticationRequirementEnforcedBySecureHardware(),
                    info.getUserAuthenticationValidityDurationSeconds());
        }
        return new Loaded(new ManagedKey(name, alias, v, role, level, created, true,
                info.isUserAuthenticationRequired()), key);
    }

    private Key load(String alias) throws GeneralSecurityException {
        try {
            return store.getKey(alias, null);
        } catch (GeneralSecurityException | java.security.ProviderException e) {
            if (Build.VERSION.SDK_INT < 33 || !transientFailure(e)) throw e;
            try {
                Thread.sleep(50);
            } catch (InterruptedException interrupted) {
                Thread.currentThread().interrupt();
                throw new KeystoreSecurityException("Interrupted");
            }
            return store.getKey(alias, null);
        }
    }

    @RequiresApi(33)
    private static boolean transientFailure(Exception error) {
        Throwable cause = error;
        for (int i = 0; i < 8 && cause != null; i++, cause = cause.getCause()) {
            if (cause instanceof android.security.KeyStoreException) {
                android.security.KeyStoreException e = (android.security.KeyStoreException) cause;
                return e.isTransientFailure() && e.getRetryPolicy() == android.security.KeyStoreException.RETRY_WITH_EXPONENTIAL_BACKOFF;
            }
        }
        return false;
    }

    private static KeySecurityLevel level(KeyInfo info) {
        if (Build.VERSION.SDK_INT < 31) {
            return info.isInsideSecureHardware() ? KeySecurityLevel.HARDWARE_UNSPECIFIED : KeySecurityLevel.SOFTWARE;
        }
        switch (info.getSecurityLevel()) {
            case KeyProperties.SECURITY_LEVEL_STRONGBOX: return KeySecurityLevel.STRONG_BOX;
            case KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT: return KeySecurityLevel.TRUSTED_ENVIRONMENT;
            case KeyProperties.SECURITY_LEVEL_SOFTWARE: return KeySecurityLevel.SOFTWARE;
            default: return KeySecurityLevel.UNKNOWN;
        }
    }

    public ManagedKey currentKey(String name) { return run(name, s -> open(name, s, s.current, null).descriptor); }
    public ManagedKey key(String name, int v) { return run(name, s -> open(name, s, v, null).descriptor); }

    public List<ManagedKey> keys(String name) {
        return run(name, s -> {
            List<ManagedKey> keys = new ArrayList<>();
            for (int v : s.entries.keySet()) keys.add(open(name, s, v, null).descriptor);
            return Collections.unmodifiableList(keys);
        });
    }

    public EncryptedEnvelope encrypt(String name, byte[] data, byte[] aad) {
        if (data == null) throw new IllegalArgumentException("Missing plaintext");
        return run(name, s -> seal(name, s, data, aad));
    }

    public EncryptedEnvelope encryptOrCreate(String name, byte[] data, byte[] aad) {
        if (data == null || data.length > 64 * 1024 * 1024 - 16 || (aad != null && aad.length > RECORD_LIMIT))
            throw new IllegalArgumentException("Invalid input size");
        validateRequest(KeyRole.AEAD, null);
        return run(name, s -> {
            if (s.current == 0) generate(name, s, KeyRole.AEAD, null);
            return seal(name, s, data, aad);
        });
    }

    private EncryptedEnvelope seal(String name, State s, byte[] data, byte[] aad) throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance(GCM);
        cipher.init(Cipher.ENCRYPT_MODE, open(name, s, s.current, KeyRole.AEAD).handle);
        byte[] iv = cipher.getIV();
        cipher.updateAAD(EncryptedEnvelope.header(name, s.current, iv, data.length + 16, aad));
        byte[] output = cipher.doFinal(data);
        if (output.length != data.length + 16) throw new KeystoreSecurityException("Unexpected GCM output");
        return new EncryptedEnvelope(name, s.current, iv, output);
    }

    public byte[] decrypt(EncryptedEnvelope envelope, byte[] aad) {
        if (envelope == null) throw new IllegalArgumentException("Missing envelope");
        return run(envelope.logicalName(), s -> unseal(s, envelope, aad));
    }

    private byte[] unseal(State s, EncryptedEnvelope input, byte[] aad) throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance(GCM);
        cipher.init(Cipher.DECRYPT_MODE, open(input.logicalName(), s, input.keyVersion(), KeyRole.AEAD).handle,
                new GCMParameterSpec(128, input.iv()));
        cipher.updateAAD(input.associatedData(aad));
        return cipher.doFinal(input.ciphertext());
    }

    private void verifyReplacement(State state, EncryptedEnvelope encrypted, byte[] aad, byte[] expected)
            throws GeneralSecurityException {
        byte[] actual = unseal(state, encrypted, aad);
        try {
            if (!MessageDigest.isEqual(actual, expected)) throw new RecordException(Reason.CORRUPT);
        } finally {
            Arrays.fill(actual, (byte) 0);
        }
    }

    public EncryptedEnvelope migrate(EncryptedEnvelope input, byte[] aad) {
        if (input == null) throw new IllegalArgumentException("Missing envelope");
        return run(input.logicalName(), s -> {
            byte[] plain = unseal(s, input, aad);
            try {
                EncryptedEnvelope replacement = seal(input.logicalName(), s, plain, aad);
                verifyReplacement(s, replacement, aad, plain);
                return replacement;
            } finally {
                Arrays.fill(plain, (byte) 0);
            }
        });
    }

    // A single private record per logical name. Its journal and data share the same lock.
    private static final int RECORD_LIMIT = 1024 * 1024;
    private static final byte[] RECORD_AAD = "Parallax/private-record/v1".getBytes(StandardCharsets.UTF_8);

    private static File record(State s) { return new File(s.file.getPath() + ".record"); }

    private static EncryptedEnvelope readEnvelope(File file, String name) throws java.io.IOException {
        if (!file.exists()) throw new RecordException(Reason.MISSING);
        try {
            EncryptedEnvelope envelope = EncryptedEnvelope.decode(PrivateFile.read(file, RECORD_LIMIT + 1024));
            if (!name.equals(envelope.logicalName())) throw new RecordException(Reason.CORRUPT);
            return envelope;
        } catch (IllegalArgumentException malformed) {
            throw new RecordException(Reason.CORRUPT);
        }
    }

    public byte[] readRecord(String name) {
        return run(name, s -> unseal(s, readEnvelope(record(s), name), RECORD_AAD));
    }

    private void writeVerified(State s, String name, byte[] data) throws Exception {
        EncryptedEnvelope envelope = seal(name, s, data, RECORD_AAD);
        PrivateFile.replace(record(s), out -> out.write(envelope.encode()),
                staged -> verifyReplacement(s, readEnvelope(staged, name), RECORD_AAD, data));
    }

    public void saveRecord(String name, byte[] data) {
        if (data == null || data.length > RECORD_LIMIT) throw new IllegalArgumentException("Invalid record size");
        validateRequest(KeyRole.AEAD, null);
        run(name, s -> {
            // An unreadable previous record must never be overwritten automatically.
            if (record(s).exists()) {
                byte[] previous = unseal(s, readEnvelope(record(s), name), RECORD_AAD);
                Arrays.fill(previous, (byte) 0);
            }
            if (s.current == 0) generate(name, s, KeyRole.AEAD, null);
            writeVerified(s, name, data);
            return null;
        });
    }

    public ManagedKey rotateRecord(String name) {
        validateRequest(KeyRole.AEAD, null);
        return run(name, s -> {
            EncryptedEnvelope old = readEnvelope(record(s), name);
            byte[] data = unseal(s, old, RECORD_AAD);
            try {
                // Resume a published rotation if replacement did not commit.
                ManagedKey next = old.keyVersion() == s.current
                        ? generate(name, s, KeyRole.AEAD, null)
                        : open(name, s, s.current, KeyRole.AEAD).descriptor;
                writeVerified(s, name, data);
                return next;
            } finally {
                Arrays.fill(data, (byte) 0);
            }
        });
    }

    public byte[] sign(String name, byte[] data) {
        if (data == null) throw new IllegalArgumentException("Missing data");
        return run(name, s -> {
            Signature sig = Signature.getInstance(ECDSA);
            sig.initSign((PrivateKey) open(name, s, s.current, KeyRole.SIGNING).handle);
            sig.update(data);
            return sig.sign();
        });
    }

    public boolean verify(String name, byte[] data, byte[] signature) {
        if (data == null || signature == null || signature.length > 72) return false;
        return run(name, s -> {
            for (int v : s.entries.descendingKeySet()) {
                open(name, s, v, KeyRole.SIGNING);
                Signature verifier = Signature.getInstance(ECDSA);
                verifier.initVerify(store.getCertificate(alias(s, v)).getPublicKey());
                verifier.update(data);
                try {
                    if (verifier.verify(signature)) return true;
                } catch (java.security.SignatureException malformed) {
                    return false;
                }
            }
            return false;
        });
    }

    public boolean isKeyUsable(String name) {
        try {
            byte[] data = new byte[32];
            new SecureRandom().nextBytes(data);
            return currentKey(name).role() == KeyRole.AEAD
                    ? Arrays.equals(data, decrypt(encrypt(name, data, null), null))
                    : verify(name, data, sign(name, data));
        } catch (KeystoreSecurityException e) {
            return false;
        }
    }

    public int prune(String name, int retain) {
        if (retain < 1) throw new IllegalArgumentException("Retain at least one version");
        return run(name, s -> {
            if (record(s).exists()) {
                EncryptedEnvelope live = readEnvelope(record(s), name);
                if (live.keyVersion() <= s.current - retain) throw new KeystoreSecurityException("Migrate record first");
                Arrays.fill(unseal(s, live, RECORD_AAD), (byte) 0);
            }
            return remove(s, retain);
        });
    }

    private int remove(State s, int retain) throws Exception {
        int count = 0;
        while (s.entries.size() > retain) {
            int v = s.entries.firstKey();
            delete(s, v);
            s.entries.remove(v);
            s.retired = v;
            if (s.entries.isEmpty()) s.retired = s.current = 0;
            s.save();
            count++;
        }
        return count;
    }

    public void destroy(String name) {
        run(name, s -> {
            if (record(s).exists()) throw new KeystoreSecurityException("Stored record still uses this key");
            return remove(s, 0);
        });
    }

    /** Explicit, irreversible reset of this dedicated record and all its key versions. */
    public void eraseRecordAndKeys(String name) {
        run(name, s -> {
            File file = record(s);
            if (file.exists() && !file.delete()) throw new RecordException(Reason.STORAGE);
            return remove(s, 0);
        });
    }

    public byte[] publicKeyDer(String name) {
        return run(name, s -> {
            open(name, s, s.current, KeyRole.SIGNING);
            return store.getCertificate(alias(s, s.current)).getPublicKey().getEncoded();
        });
    }

    private Certificate[] checkChallenge(String alias, byte[] challenge) throws GeneralSecurityException {
        Certificate[] chain = store.getCertificateChain(alias);
        if (chain == null || chain.length < 2 || chain.length > 16) {
            throw new HardwareUnavailableException("Attestation chain unavailable");
        }
        byte[] extension = AttestationExtensionParser.extensionBytes((X509Certificate) chain[0]);
        if (extension == null || (challenge != null && !MessageDigest.isEqual(challenge,
                AttestationExtensionParser.parse(extension).challenge()))) {
            throw new KeystoreSecurityException("Missing or mismatched attestation");
        }
        return chain;
    }

    private static List<byte[]> encode(Certificate[] chain) throws GeneralSecurityException {
        List<byte[]> output = new ArrayList<>();
        for (Certificate certificate : chain) output.add(certificate.getEncoded());
        return Collections.unmodifiableList(output);
    }

    public List<byte[]> attestationChainDer(String name) {
        return run(name, s -> {
            open(name, s, s.current, KeyRole.SIGNING);
            return encode(checkChallenge(alias(s, s.current), null));
        });
    }

    public AttestationProof proof(String name, byte[] challenge) {
        return collect(name, challenge, false);
    }

    public AttestationProof enroll(String name, byte[] challenge) {
        validateRequest(KeyRole.SIGNING, challenge);
        return collect(name, challenge, true);
    }

    private AttestationProof collect(String name, byte[] challenge, boolean enroll) {
        if (challenge == null || challenge.length < 16 || challenge.length > 128) throw new IllegalArgumentException();
        byte[] expected = challenge.clone();
        return run(name, s -> {
            ManagedKey key = enroll ? generate(name, s, KeyRole.SIGNING, expected)
                    : open(name, s, s.current, KeyRole.SIGNING).descriptor;
            Certificate[] chain = checkChallenge(key.keystoreAlias(), expected);
            return new AttestationProof(System.currentTimeMillis(), expected, ClientAttestor.newNonce(),
                    name, app.getPackageName(), key.securityLevel(), KeyRole.SIGNING.attestationPurposes()[0],
                    chain[0].getPublicKey().getEncoded(), encode(chain));
        });
    }
}
