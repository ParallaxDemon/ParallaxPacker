 package com.parallax.shell.util;

import android.util.Log;

import com.parallax.shell.Global;
import com.parallax.shell.MemfdLoader;
import com.parallax.shell.ParallaxJaRaha;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.ByteArrayOutputStream;
import java.io.Closeable;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.util.Enumeration;
import java.util.zip.CRC32;
import java.util.zip.CheckedInputStream;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

 public class FileUtils {
     private static final String TAG = "parallax";

     public static void unzipLibs(String sourceDir, String dataDir) {
         String abiName = EnvUtils.getAbiDirName();
         String entryName = "assets/" + Global.ZIP_LIB_DIR + "/" + abiName + "/" + Global.SHELL_SO_NAME;

         // Preferred path: load from an anonymous memfd. The shell library
         // never touches a real file in the app data directory.
         byte[] libBytes = readZipEntry(sourceDir, entryName);
         if (libBytes != null) {
             MemfdLoader.decryptShellBytes(libBytes);
             byte[] fallbackCopy = libBytes.clone();
             if (MemfdLoader.load(libBytes, Global.SHELL_SO_NAME)) {
                 ParallaxJaRaha.markLoaded();
                 Log.d(TAG, "shell library loaded from anonymous memory");
                 return;
             }
             // Legacy fallback: write the decrypted image and load it normally.
             File libsOutDir = new File(dataDir + File.separator + Global.LIB_DIR + File.separator + abiName);
             if (!libsOutDir.exists()) {
                 libsOutDir.mkdirs();
             }
             try (FileOutputStream out = new FileOutputStream(
                     new File(libsOutDir, Global.SHELL_SO_NAME))) {
                 out.write(fallbackCopy);
                 java.util.Arrays.fill(fallbackCopy, (byte) 0);
             } catch (Throwable e) {
                 Log.w(TAG, "cannot stage fallback library: " + e);
             }
         }
     }

     private static byte[] readZipEntry(String zipPath, String entryName) {
         try (ZipFile zip = new ZipFile(zipPath);
              ByteArrayOutputStream out = new ByteArrayOutputStream()) {
             Enumeration<? extends ZipEntry> entries = zip.entries();
             while (entries.hasMoreElements()) {
                 ZipEntry entry = entries.nextElement();
                 if (!entryName.equals(entry.getName())) {
                     continue;
                 }
                 byte[] buf = new byte[8192];
                 int len;
                 try (BufferedInputStream in = new BufferedInputStream(zip.getInputStream(entry))) {
                     while ((len = in.read(buf)) != -1) {
                         out.write(buf, 0, len);
                     }
                 }
                 return out.toByteArray();
             }
         } catch (Throwable ignored) {
         }
         return null;
     }

     public static long getCrc32(File f) {
         long crcResult = 0L;
         try (FileInputStream fileInputStream = new FileInputStream(f);
              CheckedInputStream checkedInputStream = new CheckedInputStream(fileInputStream, new CRC32())) {
             byte[] buf = new byte[4096];
             while (checkedInputStream.read(buf) != -1) {
             }
             crcResult = checkedInputStream.getChecksum().getValue();
         }
         catch (Throwable e){
         }
         return crcResult;
     }
     public static void unzipInNeeded(String zipFilePath, String entryName, String outDir){
         long start = System.currentTimeMillis();
         File out = new File(outDir);
         if(!out.exists()){
             out.mkdirs();
         }

         long localFileCrc = 0L;
         File entryFile = new File(outDir + File.separator  + Global.SHELL_SO_NAME);
         if(entryFile.exists()){
             localFileCrc = getCrc32(entryFile);
         }
         try (ZipFile zip = new ZipFile(zipFilePath)) {
             Enumeration<? extends ZipEntry> entries = zip.entries();
             while(entries.hasMoreElements()){
                 ZipEntry entry = entries.nextElement();

                 if(!entry.getName().equals(entryName)) {
                     continue;
                 }

                 if(localFileCrc != entry.getCrc()) {
                     byte[] buf = new byte[4096];
                     int len = -1;

                     try (FileOutputStream fileOutputStream = new FileOutputStream(entryFile);
                          BufferedOutputStream bufferedOutputStream = new BufferedOutputStream(fileOutputStream);
                          BufferedInputStream bufferedInputStream = new BufferedInputStream(zip.getInputStream(entry))) {
                         while ((len = bufferedInputStream.read(buf)) != -1) {
                             bufferedOutputStream.write(buf, 0, len);
                         }
                     }
                     Log.d(TAG, "unzip '" + entry.getName() + "' success. local = " + localFileCrc + ", zip = " + entry.getCrc());
                     break;
                 }
                 else {
                     Log.w(TAG, "no need unzip");
                 }
             }
         }
         catch (Exception e) {
             e.printStackTrace();
         }
         Log.d(TAG, "unzip libs took: " + (System.currentTimeMillis() - start) + "ms" );
     }

    public static void close(Closeable closeable){
        if(closeable != null){
            try {
                closeable.close();
            } catch (IOException e) {
                e.printStackTrace();
            }
        }
    }

}
