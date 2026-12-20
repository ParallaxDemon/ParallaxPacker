package com.parallax.keystore;

import android.system.Os;
import android.system.OsConstants;

import java.io.DataInputStream;
import java.io.File;
import java.io.FileDescriptor;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;

/** Only called under the journal lock. Commit a verified sibling by atomic rename. */
final class PrivateFile {
    private PrivateFile() {}

    interface Writer { void write(FileOutputStream out) throws Exception; }
    interface Check { void verify(File staged) throws Exception; }

    static void replace(File destination, Writer writer, Check check) throws Exception {
        File tmp = new File(destination.getPath() + ".tmp");
        try {
            try (FileOutputStream stream = new FileOutputStream(tmp)) {
                writer.write(stream);
                stream.getFD().sync();
            }
            check.verify(tmp);
            if (Thread.currentThread().isInterrupted()) throw new InterruptedException();
            Os.rename(tmp.getPath(), destination.getPath());
            FileDescriptor dir = Os.open(destination.getParent(), OsConstants.O_RDONLY, 0);
            try {
                Os.fsync(dir);
            } finally {
                Os.close(dir);
            }
        } finally {
            if (tmp.exists() && !tmp.delete()) throw new IOException("Staging cleanup failed");
        }
    }

    static byte[] read(File file, int max) throws IOException {
        try (DataInputStream input = new DataInputStream(new FileInputStream(file))) {
            long length = file.length();
            if (length < 1 || length > max) throw new IOException("Invalid record length");
            byte[] bytes = new byte[(int) length];
            input.readFully(bytes);
            if (input.read() != -1) throw new IOException("Record changed");
            return bytes;
        }
    }
}
