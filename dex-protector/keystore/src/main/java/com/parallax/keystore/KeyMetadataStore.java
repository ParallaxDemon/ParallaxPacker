package com.parallax.keystore;

import android.content.Context;
import android.content.SharedPreferences;

import com.parallax.keystore.exceptions.KeystoreSecurityException;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.RandomAccessFile;
import java.nio.channels.FileLock;
import java.util.TreeMap;
import java.util.zip.CRC32;
import java.util.zip.CheckedInputStream;
import java.util.zip.CheckedOutputStream;

/** One bounded, non-secret journal per logical key. Only the manager mutates it. */
public final class KeyMetadataStore {
    private static final Object PROCESS_LOCK = new Object();
    private static final int MAGIC = 0x44504b31;
    static final int LIMIT = 4096;
    private final File directory;
    private final Context app;

    public KeyMetadataStore(Context context) {
        if (context == null) throw new IllegalArgumentException("Missing context");
        app = context.getApplicationContext();
        directory = new File(app.getNoBackupFilesDir(), "dpt-keys");
    }

    interface Operation<T> {
        T run(State state) throws Exception;
    }

    <T> T locked(String name, String prefix, Operation<T> operation) throws Exception {
        synchronized (PROCESS_LOCK) {
            if (!directory.isDirectory() && !directory.mkdirs() && !directory.isDirectory()) {
                throw new KeystoreSecurityException("Key storage unavailable");
            }
            try (RandomAccessFile lock = new RandomAccessFile(new File(directory, "lock"), "rw");
                 FileLock held = lock.getChannel().lock()) {
                State state = new State(new File(directory, prefix));
                if (state.file.exists()) state.read();
                else state.importLegacy(app.getSharedPreferences("dpt_keystore_metadata", 0), name);
                state.validate();
                return operation.run(state);
            }
        }
    }

    static final class Entry {
        final KeyRole role;
        final KeySecurityLevel level;
        final long created;

        Entry(KeyRole role, KeySecurityLevel level, long created) {
            this.role = role;
            this.level = level;
            this.created = created;
        }
    }

    static final class State {
        final File file;
        final TreeMap<Integer, Entry> entries = new TreeMap<>();
        int current;
        int retired;
        int pending;

        State(File file) { this.file = file; }

        private void importLegacy(SharedPreferences prefs, String name) {
            current = prefs.getInt("version." + name, 0);
            retired = prefs.getInt("retired_before." + name, 0);
            checkBounds();
            for (int v = retired + 1; v <= current; v++) {
                String suffix = name + "." + v;
                if (v == current && !prefs.contains("created." + suffix)
                        && !prefs.contains("level." + suffix) && !prefs.contains("role." + suffix)) {
                    // Legacy nextVersion() published this number before generation.
                    pending = current--;
                    break;
                }
                entries.put(v, new Entry(KeyRole.values()[prefs.getInt("role." + suffix, -1)],
                        KeySecurityLevel.values()[prefs.getInt("level." + suffix, -1)],
                        prefs.getLong("created." + suffix, 0)));
            }
        }

        private void checkBounds() {
            if (retired < 0 || current < retired || current >= Integer.MAX_VALUE - 1
                    || current - retired > LIMIT || (pending != 0 && pending != current + 1)) {
                throw new KeystoreSecurityException("Invalid key counters");
            }
        }

        private void validate() {
            checkBounds();
            if (entries.size() != current - retired) throw new KeystoreSecurityException("Missing metadata");
            for (Entry entry : entries.values()) {
                if (entry.created <= 0 || entry.level == KeySecurityLevel.UNKNOWN) {
                    throw new KeystoreSecurityException("Invalid key descriptor");
                }
            }
        }

        private void read() throws Exception {
            CRC32 crc = new CRC32();
            try (DataInputStream in = new DataInputStream(new CheckedInputStream(new FileInputStream(file), crc))) {
                if (in.readInt() != MAGIC) throw new KeystoreSecurityException("Unknown metadata format");
                current = in.readInt();
                retired = in.readInt();
                pending = in.readInt();
                checkBounds();
                for (int v = retired + 1; v <= current; v++) {
                    entries.put(v, new Entry(KeyRole.values()[in.readUnsignedByte()],
                            KeySecurityLevel.values()[in.readUnsignedByte()], in.readLong()));
                }
                if (crc.getValue() != in.readLong() || in.read() != -1) {
                    throw new KeystoreSecurityException("Corrupt key metadata");
                }
            }
        }

        void save() throws Exception {
            validate();
            PrivateFile.replace(file, stream -> {
                CRC32 crc = new CRC32();
                DataOutputStream out = new DataOutputStream(new CheckedOutputStream(stream, crc));
                out.writeInt(MAGIC);
                out.writeInt(current);
                out.writeInt(retired);
                out.writeInt(pending);
                for (Entry entry : entries.values()) {
                    out.writeByte(entry.role.ordinal());
                    out.writeByte(entry.level.ordinal());
                    out.writeLong(entry.created);
                }
                out.writeLong(crc.getValue());
                out.flush();
            }, staged -> {
                State written = new State(staged);
                written.read();
                written.validate();
            });
        }
    }
}
