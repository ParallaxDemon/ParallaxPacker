package com.parallax.parallax;

import android.content.Context;
import android.os.Build;

import androidx.annotation.RequiresApi;

import com.parallax.keystore.EncryptedEnvelope;
import com.parallax.keystore.HardwareKeyManager;
import com.parallax.keystore.KeyPolicy;
import com.parallax.keystore.exceptions.HardwareUnavailableException;

import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.Future;
import java.util.concurrent.FutureTask;
import java.util.concurrent.atomic.AtomicReference;
import java.util.Arrays;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;

/** Optional app-data API. No work in Application startup or native initialization. */
public final class AppData {
    private static final String DATA = "app.data";
    private static final String DEVICE = "app.device";
    private static final String NOTE = "app.note.v1";
    private static final ThreadPoolExecutor WORKER = new ThreadPoolExecutor(0, 1, 20,
            TimeUnit.SECONDS, new ArrayBlockingQueue<>(8), r -> new Thread(r, "app-data"));
    private final Context app;
    private final KeyPolicy policy;
    private HardwareKeyManager manager; // confined to WORKER

    public AppData(Context context, KeyPolicy policy) {
        if (!policy.requireHardwareBacked() || !policy.rejectSoftwareBacked() || policy.requireAttestation())
            throw new IllegalArgumentException("Select a hardware policy; enroll separately");
        this.app = context.getApplicationContext();
        this.policy = policy;
    }

    public static boolean supportedApi() { return Build.VERSION.SDK_INT >= 23; }

    @RequiresApi(23)
    private HardwareKeyManager keys() {
        if (manager == null) manager = new HardwareKeyManager(app, policy);
        return manager;
    }

    private static byte[] copy(byte[] bytes, int max) {
        if (bytes == null || bytes.length > max) throw new IllegalArgumentException("Invalid input size");
        return bytes.clone();
    }

    private enum Operation { SAVE, LOAD, ROTATE, ENCRYPT }

    private Future<byte[]> submit(byte[] input, Operation operation, byte[] aad) {
        AtomicReference<byte[]> pending = new AtomicReference<>(copy(input, 1024 * 1024));
        FutureTask<byte[]> task = new FutureTask<byte[]>(() -> {
            byte[] data = pending.getAndSet(null);
            if (data == null) throw new java.util.concurrent.CancellationException();
            try {
                if (Build.VERSION.SDK_INT < 23) throw new HardwareUnavailableException("API 23 required");
                HardwareKeyManager manager = keys();
                switch (operation) {
                    case SAVE:
                        manager.saveRecord(NOTE, data);
                        return new byte[0];
                    case LOAD:
                        return manager.readRecord(NOTE);
                    case ROTATE:
                        manager.rotateRecord(NOTE);
                        manager.prune(NOTE, 1);
                        return new byte[0];
                    case ENCRYPT:
                        return manager.encryptOrCreate(DATA, data, aad).encode();
                    default:
                        throw new IllegalStateException("Unexpected operation");
                }
            } finally {
                Arrays.fill(data, (byte) 0);
            }
        }) {
            @Override protected void done() {
                byte[] remaining = pending.getAndSet(null);
                if (remaining != null) Arrays.fill(remaining, (byte) 0);
                if (isCancelled()) WORKER.remove(this);
            }
        };
        try {
            WORKER.execute(task);
            return task;
        } catch (java.util.concurrent.RejectedExecutionException full) {
            task.cancel(false);
            throw full;
        }
    }

    public Future<byte[]> saveNote(byte[] plaintext) {
        return submit(plaintext, Operation.SAVE, null);
    }

    public Future<byte[]> loadNote() {
        return submit(new byte[0], Operation.LOAD, null);
    }

    public Future<byte[]> rotateNote() {
        return submit(new byte[0], Operation.ROTATE, null);
    }

    public Future<byte[]> encrypt(byte[] plaintext, byte[] recordId) {
        byte[] aad = copy(recordId, 4096);
        return submit(plaintext, Operation.ENCRYPT, aad);
    }

    public Future<byte[]> decrypt(byte[] ciphertext, byte[] recordId) {
        byte[] data = copy(ciphertext, 1024 * 1024 + 128);
        byte[] aad = copy(recordId, 4096);
        return WORKER.submit(() -> {
            if (Build.VERSION.SDK_INT < 23) throw new HardwareUnavailableException("API 23 required");
            EncryptedEnvelope envelope = EncryptedEnvelope.decode(data);
            if (!DATA.equals(envelope.logicalName())) throw new IllegalArgumentException("Unexpected key");
            return keys().decrypt(envelope, aad);
        });
    }

    /** Explicit enrollment/rotation; never called automatically during signing. */
    public Future<byte[]> enroll(byte[] serverChallenge) {
        byte[] challenge = copy(serverChallenge, 128);
        return WORKER.submit(() -> {
            if (Build.VERSION.SDK_INT < 24) throw new HardwareUnavailableException("API 24 required");
            return keys().enroll(DEVICE, challenge).encode();
        });
    }

    public Future<byte[]> signChallenge(byte[] serverChallenge) {
        byte[] challenge = copy(serverChallenge, 128);
        if (challenge.length < 16) throw new IllegalArgumentException("Short challenge");
        return WORKER.submit(() -> {
            if (Build.VERSION.SDK_INT < 23) throw new HardwareUnavailableException("API 23 required");
            return keys().sign(DEVICE, challenge);
        });
    }
}
