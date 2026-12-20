package com.parallax.shell;

import android.system.Os;
import android.util.Log;

import java.io.FileDescriptor;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.util.Arrays;

/**
 * Loads the shell library from an anonymous memfd instead of a file on disk.
 * The protected APK only carries an encrypted asset; no plain .so is ever
 * written to the app data directory. Older devices fall back to disk loading.
 */
public final class MemfdLoader {
    private static final String TAG = "parallax_memfd";
    // Linux memfd flags: MFD_CLOEXEC is 0x0001 (not O_CLOEXEC's 0x80000).
    private static final int MFD_CLOEXEC = 0x0001;
    private static final int MFD_ALLOW_SEALING = 0x0002;
    private static final int SEEK_SET = 0;

    private static final FileDescriptor[] KEEP_ALIVE = new FileDescriptor[8];
    private static int keepIndex;
    private static volatile boolean loaded;

    private MemfdLoader() {
    }

    public static boolean isLoaded() {
        return loaded;
    }

    /** Undo the outer XOR layer so the asset never contains a valid ELF. */
    public static void decryptShellBytes(byte[] data) {
        if (data == null || data.length == 0) {
            return;
        }
        byte[] key = ParallaxHuYaarBhai.z(884422110,
                28, 186, 151, 160, 131, 220, 124, 107, 234, 131, 15, 73, 105, 82, 160, 168)
                .getBytes(java.nio.charset.StandardCharsets.US_ASCII);
        // Only the first page was scrambled at build time.
        int limit = Math.min(data.length, 4096);
        for (int i = 0; i < limit; i++) {
            data[i] = (byte) (data[i] ^ key[i % key.length]);
        }
    }

    /** Consumes and wipes soBytes. Returns true only when dlopen succeeded. */
    public static boolean load(byte[] soBytes, String libName) {
        if (soBytes == null || soBytes.length == 0) {
            return false;
        }
        FileDescriptor fd = null;
        try {
            // Reflection keeps minSdk 21 builds lint-clean; on older devices
            // the call fails and the disk fallback takes over.
            Class<?> osClass = Class.forName("android.system.Os");
            Method create = osClass.getMethod("memfd_create", String.class, int.class);
            fd = (FileDescriptor) create.invoke(null,
                    libName + "_parallax", MFD_CLOEXEC | MFD_ALLOW_SEALING);
            // No fchmod: Android denies chmod on memfd, and the default mode is
            // already executable for dlopen (verified on ART).

            int written = 0;
            while (written < soBytes.length) {
                int count = Os.write(fd, soBytes, written, soBytes.length - written);
                if (count <= 0) {
                    break;
                }
                written += count;
            }
            if (written != soBytes.length) {
                Log.w(TAG, "short memfd write: " + written + "/" + soBytes.length);
                return false;
            }
            Os.lseek(fd, 0, SEEK_SET);

            // Keep the descriptor reachable for the lifetime of the mapping.
            synchronized (MemfdLoader.class) {
                KEEP_ALIVE[keepIndex++ % KEEP_ALIVE.length] = fd;
            }

            int raw = fdInt(fd);
            System.load("/proc/self/fd/" + raw);
            loaded = true;
            Log.d(TAG, "shell library loaded from anonymous memfd fd=" + raw);
            return true;
        } catch (Throwable t) {
            Log.w(TAG, "memfd load unavailable, use disk fallback: " + t);
            return false;
        } finally {
            // No plaintext library image should linger in a Java heap array.
            Arrays.fill(soBytes, (byte) 0);
        }
    }

    private static int fdInt(FileDescriptor fd) throws Exception {
        Field field = FileDescriptor.class.getDeclaredField("descriptor");
        field.setAccessible(true);
        return field.getInt(fd);
    }
}
