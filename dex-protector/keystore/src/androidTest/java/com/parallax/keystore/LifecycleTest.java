package com.parallax.keystore;

import android.content.Context;
import android.os.SystemClock;

import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.filters.SdkSuppress;
import androidx.test.platform.app.InstrumentationRegistry;

import com.parallax.keystore.exceptions.HardwareUnavailableException;
import com.parallax.keystore.exceptions.KeyInvalidatedException;
import com.parallax.keystore.exceptions.KeyNotFoundException;
import com.parallax.keystore.exceptions.KeystoreSecurityException;
import com.parallax.keystore.exceptions.RecordException;
import com.parallax.parallax.AppData;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;

import java.io.File;
import java.io.RandomAccessFile;
import java.security.KeyStore;
import java.util.Arrays;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

/** Actual AndroidKeyStore even when the virtual device only implements software. */
@RunWith(AndroidJUnit4.class)
@SdkSuppress(minSdkVersion = 23)
public class LifecycleTest {
    private final Context app = InstrumentationRegistry.getInstrumentation().getTargetContext();
    private final String name = "lifecycle." + System.nanoTime();
    private final byte[] data = {1, 2, 3};
    private HardwareKeyManager keys;

    private HardwareKeyManager manager() {
        return new HardwareKeyManager(app, KeyPolicy.softwareAllowedForLocalTestsOnly());
    }

    @Before public void before() {
        long start = SystemClock.elapsedRealtimeNanos();
        keys = manager();
        timing("init", start);
    }

    private void timing(String op, long start) {
        android.util.Log.i("KeyLatency", op + "_us=" + (SystemClock.elapsedRealtimeNanos() - start) / 1000);
    }

    @After public void cleanup() { keys.eraseRecordAndKeys(name); }

    @Test public void privateRecordSurvivesRotationAndRefusesTamperedReplacement() throws Exception {
        assertEquals(RecordException.Reason.MISSING,
                assertThrows(RecordException.class, () -> keys.readRecord(name)).reason);
        keys.saveRecord(name, data);
        assertArrayEquals(data, manager().readRecord(name));
        keys.rotate(name, KeyRole.AEAD);
        assertThrows(KeystoreSecurityException.class, () -> keys.prune(name, 1));
        assertEquals(2, manager().rotateRecord(name).version());
        assertEquals(1, keys.prune(name, 1));
        assertArrayEquals(data, keys.readRecord(name));
        File record = new File(app.getNoBackupFilesDir(), "dpt-keys/" + HardwareKeyManager.prefix(name) + ".record");
        try (RandomAccessFile file = new RandomAccessFile(record, "rw")) {
            long index = file.length() - 1;
            file.seek(index);
            int last = file.read();
            file.seek(index);
            file.write(last ^ 1);
        }
        assertThrows(KeystoreSecurityException.class, () -> keys.saveRecord(name, new byte[]{9}));
        assertThrows(KeystoreSecurityException.class, () -> keys.rotateRecord(name));
        assertThrows(KeystoreSecurityException.class, () -> keys.destroy(name));
    }

    @Test public void failedStageLeavesOriginalIntact() throws Exception {
        keys.saveRecord(name, data);
        File record = new File(app.getNoBackupFilesDir(), "dpt-keys/" + HardwareKeyManager.prefix(name) + ".record");
        assertThrows(java.io.IOException.class, () -> PrivateFile.replace(record, out -> out.write(0),
                staged -> { throw new java.io.IOException("Injected staging failure"); }));
        assertArrayEquals(data, keys.readRecord(name));
        assertFalse(new File(record.getPath() + ".tmp").exists());
    }

    @Test public void facadeUsesHardwareOrExplicitlyRejectsSoftware() throws Exception {
        assertThrows(IllegalArgumentException.class, () -> new AppData(app, KeyPolicy.softwareAllowedForLocalTestsOnly()));
        AppData vault = new AppData(app, KeyPolicy.STRONGBOX_PREFERRED_WITH_TEE_FALLBACK);
        ManagedKey probe = keys.getOrCreate(name, KeyRole.AEAD);
        try {
            if (!probe.securityLevel().isHardwareBacked()) {
                java.util.concurrent.ExecutionException failure = assertThrows(java.util.concurrent.ExecutionException.class,
                        () -> vault.saveNote(data).get(30, TimeUnit.SECONDS));
                assertTrue(failure.getCause() instanceof HardwareUnavailableException);
            } else {
                vault.saveNote(data).get(30, TimeUnit.SECONDS);
                vault.rotateNote().get(30, TimeUnit.SECONDS);
                assertArrayEquals(data, vault.loadNote().get(30, TimeUnit.SECONDS));
            }
        } finally {
            keys.eraseRecordAndKeys("app.note.v1");
        }
    }

    @Test public void concurrentRotationSerializesAndPreservesData() throws Exception {
        keys.saveRecord(name, data);
        ExecutorService pool = Executors.newFixedThreadPool(3);
        try {
            Future<ManagedKey> first = pool.submit(() -> manager().rotateRecord(name));
            Future<ManagedKey> second = pool.submit(() -> manager().rotateRecord(name));
            Future<byte[]> read = pool.submit(() -> manager().readRecord(name));
            assertFalse(first.get(30, TimeUnit.SECONDS).version() == second.get(30, TimeUnit.SECONDS).version());
            assertArrayEquals(data, read.get(30, TimeUnit.SECONDS));
            assertArrayEquals(data, manager().readRecord(name));
        } finally {
            pool.shutdownNow();
        }
    }

    @Test public void tamperRotationMigrationRetirementAndDeletion() {
        long start = SystemClock.elapsedRealtimeNanos();
        keys.getOrCreate(name, KeyRole.AEAD);
        timing("generate", start);
        start = SystemClock.elapsedRealtimeNanos();
        EncryptedEnvelope e = keys.encrypt(name, data, data);
        timing("encrypt", start);
        start = SystemClock.elapsedRealtimeNanos();
        assertArrayEquals(data, manager().decrypt(e, data));
        timing("reopen_decrypt", start);
        assertFalse(Arrays.equals(e.iv(), keys.encrypt(name, data, data).iv()));
        assertThrows(KeystoreSecurityException.class, () -> keys.decrypt(e, null));
        for (int i : new int[]{0, e.ciphertext().length - 1}) {
            byte[] bytes = e.ciphertext();
            bytes[i] ^= 1;
            EncryptedEnvelope bad = new EncryptedEnvelope(name, 1, e.iv(), bytes);
            assertThrows(KeystoreSecurityException.class, () -> keys.decrypt(bad, data));
        }
        keys.rotate(name, KeyRole.AEAD);
        EncryptedEnvelope migrated = keys.migrate(e, data);
        assertEquals(2, migrated.keyVersion());
        assertEquals(1, keys.prune(name, 1));
        assertThrows(KeyInvalidatedException.class, () -> keys.decrypt(e, data));
        assertArrayEquals(data, keys.decrypt(migrated, data));
        keys.destroy(name);
        assertThrows(KeyNotFoundException.class, () -> keys.decrypt(migrated, data));
        keys.getOrCreate(name, KeyRole.AEAD);
        assertThrows(KeystoreSecurityException.class, () -> keys.decrypt(e, data));
    }

    @Test public void exactTeeRejectsUnprovenRecordsWithoutReplacingThem() {
        keys.saveRecord(name, data);
        ManagedKey original = keys.currentKey(name);
        HardwareKeyManager tee = new HardwareKeyManager(app, KeyPolicy.TEE_REQUIRED);
        if (original.securityLevel() == KeySecurityLevel.TRUSTED_ENVIRONMENT) {
            assertArrayEquals(data, tee.readRecord(name));
            assertEquals(KeySecurityLevel.TRUSTED_ENVIRONMENT, tee.rotateRecord(name).securityLevel());
        } else {
            assertThrows(HardwareUnavailableException.class, () -> tee.readRecord(name));
            assertThrows(HardwareUnavailableException.class, () -> tee.saveRecord(name, new byte[]{4}));
            assertThrows(HardwareUnavailableException.class, () -> tee.rotateRecord(name));
            assertEquals(original.version(), keys.currentKey(name).version());
        }
        assertArrayEquals(data, manager().readRecord(name));
    }

    @Test public void exactTeeGenerationPublishesOnlyConfirmedTier() throws Exception {
        HardwareKeyManager tee = new HardwareKeyManager(app, KeyPolicy.TEE_REQUIRED);
        try {
            tee.generateKey(name, KeyRole.SIGNING);
        } catch (HardwareUnavailableException unsupported) {
            assertThrows(KeyNotFoundException.class, () -> keys.currentKey(name));
            KeyStore provider = KeyStore.getInstance("AndroidKeyStore");
            provider.load(null);
            assertFalse(provider.containsAlias(HardwareKeyManager.prefix(name) + "1"));
            ManagedKey probe = keys.generateKey(name, KeyRole.SIGNING);
            assertFalse(probe.securityLevel() == KeySecurityLevel.TRUSTED_ENVIRONMENT);
            return;
        }
        assertTrue(android.os.Build.VERSION.SDK_INT >= 31);
        assertEquals(KeySecurityLevel.TRUSTED_ENVIRONMENT, manager().currentKey(name).securityLevel());
    }

    @Test public void hardwarePolicyRechecksReopenedKeys() {
        ManagedKey key = keys.getOrCreate(name, KeyRole.AEAD);
        HardwareKeyManager strict = new HardwareKeyManager(app, KeyPolicy.STRONGBOX_REQUIRED);
        if (key.securityLevel() != KeySecurityLevel.STRONG_BOX) {
            assertThrows(HardwareUnavailableException.class, () -> strict.currentKey(name));
        }
        HardwareKeyManager preferred = new HardwareKeyManager(app, KeyPolicy.STRONGBOX_PREFERRED_WITH_TEE_FALLBACK);
        if (key.securityLevel().isHardwareBacked()) {
            assertEquals(key.securityLevel(), preferred.currentKey(name).securityLevel());
        } else {
            assertThrows(HardwareUnavailableException.class, () -> preferred.currentKey(name));
        }
    }

    @Test public void missingAliasDoesNotTriggerReplacement() throws Exception {
        ManagedKey key = keys.getOrCreate(name, KeyRole.AEAD);
        KeyStore provider = KeyStore.getInstance("AndroidKeyStore");
        provider.load(null);
        provider.deleteEntry(key.keystoreAlias());
        assertThrows(KeyNotFoundException.class, () -> keys.getOrCreate(name, KeyRole.AEAD));
        assertFalse(provider.containsAlias(key.keystoreAlias()));
    }

    @Test public void permanentInvalidationIsDistinctFromAuthenticationTimeout() {
        assertTrue(HardwareKeyManager.failure(new java.security.InvalidKeyException(
                new android.security.keystore.KeyPermanentlyInvalidatedException())) instanceof KeyInvalidatedException);
        assertFalse(HardwareKeyManager.failure(new android.security.keystore.UserNotAuthenticatedException())
                instanceof KeyInvalidatedException);
    }

    @Test public void concurrentInitializationCreatesOneVersion() throws Exception {
        ExecutorService pool = Executors.newFixedThreadPool(4);
        try {
            java.util.List<Future<Integer>> jobs = new java.util.ArrayList<>();
            for (int i = 0; i < 8; i++) jobs.add(pool.submit(() -> manager().getOrCreate(name, KeyRole.SIGNING).version()));
            for (Future<Integer> job : jobs) assertEquals(1, job.get(30, TimeUnit.SECONDS).intValue());
            assertTrue(keys.verify(name, data, keys.sign(name, data)));
        } finally {
            pool.shutdownNow();
        }
    }

    @Test public void interruptedRotationAndCorruptJournal() throws Exception {
        keys.getOrCreate(name, KeyRole.AEAD);
        EncryptedEnvelope original = keys.encrypt(name, data, null);
        String prefix = HardwareKeyManager.prefix(name);
        new KeyMetadataStore(app).locked(name, prefix, s -> {
            s.pending = 2;
            s.save();
            return null;
        });
        javax.crypto.KeyGenerator orphan = javax.crypto.KeyGenerator.getInstance("AES", "AndroidKeyStore");
        orphan.init(new android.security.keystore.KeyGenParameterSpec.Builder(prefix + "2",
                android.security.keystore.KeyProperties.PURPOSE_ENCRYPT)
                .setBlockModes("GCM").setEncryptionPaddings("NoPadding").setKeySize(256).build());
        orphan.generateKey();
        assertArrayEquals(data, manager().decrypt(original, null));
        KeyStore store = KeyStore.getInstance("AndroidKeyStore");
        store.load(null);
        assertFalse(store.containsAlias(prefix + "2"));
        File journal = new File(app.getNoBackupFilesDir(), "dpt-keys/" + prefix);
        try (RandomAccessFile file = new RandomAccessFile(journal, "rw")) {
            int first = file.readInt();
            try {
                file.seek(0);
                file.writeInt(0);
                assertThrows(KeystoreSecurityException.class, () -> manager().getOrCreate(name, KeyRole.AEAD));
            } finally {
                file.seek(0);
                file.writeInt(first);
            }
        }
        assertArrayEquals(data, manager().decrypt(original, null));
    }

    @Test public void restart() {
        String mode = InstrumentationRegistry.getArguments().getString("phase", "both");
        String id = "restart.test";
        android.content.SharedPreferences prefs = app.getSharedPreferences("restart", 0);
        if (!"read".equals(mode)) {
            keys.getOrCreate(id, KeyRole.AEAD);
            assertTrue(prefs.edit().putString("envelope", keys.encrypt(id, data, null).toBase64Url()).commit());
        }
        if (!"write".equals(mode)) {
            try {
                assertArrayEquals(data, manager().decrypt(EncryptedEnvelope.fromBase64Url(
                        prefs.getString("envelope", "")), null));
            } finally {
                keys.destroy(id);
                assertTrue(prefs.edit().remove("envelope").commit());
            }
        }
    }
}
