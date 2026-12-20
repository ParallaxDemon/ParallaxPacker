package com.parallax.shell;

import android.app.Activity;
import android.app.Application;
import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.os.Build;
import android.os.Debug;
import android.provider.Settings;

import com.parallax.shell.util.EnvUtils;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileReader;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Locale;

/** Central Parallax device-policy and runtime protection gate. */
final class ParallaxBhaiya {
    static final int CLEAR = 0;
    static final int ROOT = 1;
    static final int DEVELOPER_UNAUTHORIZED = 2;
    static final int VIRTUAL = 3;
    static final int DEBUG_OR_TAMPER = 4;

    private static final int NATIVE_TRACER = 1;
    private static final int NATIVE_VIRTUAL = 2;
    private static final int NATIVE_HOOK_FRAMEWORK = 4;

    /*
     * Put SHA-256(ANDROID_ID) values here to authorize selected phones while
     * Developer Options is enabled. Empty means no Developer Options device
     * is authorized.
     */
    private static final String[] AUTHORIZED_DEVICE_SHA256 = {};

    // Developer Options gate is currently disabled. Flip to true to re-enable.
    private static final boolean BLOCK_DEVELOPER_OPTIONS = false;

    private static volatile int fridaServerState = -1;
    private static volatile int jdwpThreadState = -1;

    private ParallaxBhaiya() {
    }

    private static native int nativeEnvironmentState();

    static int evaluateEarly() {
        if (Global.sProtectionBlockReason != CLEAR) {
            return Global.sProtectionBlockReason;
        }
        if (ParallaxHuYaarBhai.isRootedDevice()) return block(ROOT);
        if (isVirtualEnvironment()) return block(VIRTUAL);
        if (isJavaHookEnvironment()) return block(DEBUG_OR_TAMPER);
        if (hasJdwpThread()) return block(DEBUG_OR_TAMPER);
        if (isDebuggerOrDebuggable()) return block(DEBUG_OR_TAMPER);
        return CLEAR;
    }

    static int evaluate(Context context) {
        int reason = evaluateEarly();
        if (reason != CLEAR) return reason;
        if (BLOCK_DEVELOPER_OPTIONS && context != null
                && isDeveloperOptionsEnabled(context) && !isAuthorizedDevice(context)) {
            return block(DEVELOPER_UNAUTHORIZED);
        }
        return CLEAR;
    }

    static int evaluateNativeAfterLoad() {
        if (Global.sProtectionBlockReason != CLEAR) {
            return Global.sProtectionBlockReason;
        }
        try {
            int flags = nativeEnvironmentState();
            if ((flags & NATIVE_VIRTUAL) != 0) return block(VIRTUAL);
            if ((flags & (NATIVE_TRACER | NATIVE_HOOK_FRAMEWORK)) != 0) {
                return block(DEBUG_OR_TAMPER);
            }
        } catch (Throwable ignored) {
        }
        return CLEAR;
    }

    static Activity newBlockedActivity(int reason) {
        if (reason == ROOT) return new ParallaxHuMaalik();
        if (reason == DEVELOPER_UNAUTHORIZED) return new ParallaxKaBhaiJangu();
        if (reason == VIRTUAL) return new ParallaxVirtualBhaiya();
        return new ParallaxBhaiKiSecurity();
    }

    static void installActivityBlocker(Application application) {
        ParallaxDialogBhaiya.installActivityBlocker(application);
    }

    static void showProtectionDialog(Activity activity, int reason) {
        ParallaxDialogBhaiya.show(activity, reason);
    }

    private static int block(int reason) {
        Global.sProtectionBlockReason = reason;
        Global.sRootBlocked = reason == ROOT;
        return reason;
    }

    private static boolean isDeveloperOptionsEnabled(Context context) {
        try {
            return Settings.Global.getInt(
                    context.getContentResolver(),
                    Settings.Global.DEVELOPMENT_SETTINGS_ENABLED,
                    0) == 1;
        } catch (Throwable ignored) {
            return false;
        }
    }

    private static boolean isAuthorizedDevice(Context context) {
        if (AUTHORIZED_DEVICE_SHA256.length == 0) return false;
        try {
            String id = Settings.Secure.getString(
                    context.getContentResolver(), Settings.Secure.ANDROID_ID);
            if (id == null || id.length() == 0) return false;

            MessageDigest digest = MessageDigest.getInstance(
                    ParallaxHuYaarBhai.z(1194276548, 130, 213, 36, 80, 154, 146, 197));
            byte[] hash = digest.digest(id.getBytes(StandardCharsets.UTF_8));
            char[] hex = {'0','1','2','3','4','5','6','7','8','9','a','b','c','d','e','f'};
            StringBuilder out = new StringBuilder(64);
            for (byte b : hash) {
                int v = b & 0xff;
                out.append(hex[(v >>> 4) & 15]).append(hex[v & 15]);
            }
            String actual = out.toString();
            for (String allowed : AUTHORIZED_DEVICE_SHA256) {
                if (allowed != null && actual.equalsIgnoreCase(allowed.replace(":", "").trim())) {
                    return true;
                }
            }
        } catch (Throwable ignored) {
        }
        return false;
    }

    private static boolean isDebuggerOrDebuggable() {
        try {
            if (Debug.isDebuggerConnected() || Debug.waitingForDebugger()) return true;
        } catch (Throwable ignored) {
        }
        try {
            ApplicationInfo info = EnvUtils.getApplicationInfo();
            return info != null && (info.flags & ApplicationInfo.FLAG_DEBUGGABLE) != 0;
        } catch (Throwable ignored) {
            return false;
        }
    }

    private static boolean isJavaHookEnvironment() {
        return hasKnownHookClasses() || hasHookMarkerInMaps() || isFridaServerRunning();
    }

    /** Scan proc cmdline entries for a live frida-server process. */
    private static boolean isFridaServerRunning() {
        int cached = fridaServerState;
        if (cached != -1) {
            return cached == 1;
        }
        boolean found = false;
        final String marker = ParallaxHuYaarBhai.z(773100301, 138, 112, 205, 199, 93, 133, 82, 122, 234, 230, 29, 248);
        File[] processes = new File(ParallaxHuYaarBhai.z(771100101, 26, 194, 99, 2, 214)).listFiles();
        if (processes != null) {
            byte[] buffer = new byte[512];
            for (File process : processes) {
                String name = process.getName();
                if (name.isEmpty() || !Character.isDigit(name.charAt(0))) {
                    continue;
                }
                File cmdline = new File(process,
                        ParallaxHuYaarBhai.z(772100201, 115, 55, 191, 100, 17, 150, 115));
                FileInputStream in = null;
                try {
                    in = new FileInputStream(cmdline);
                    int count = in.read(buffer);
                    if (count > 0 && new String(buffer, 0, count, StandardCharsets.UTF_8).contains(marker)) {
                        found = true;
                        break;
                    }
                } catch (Throwable ignored) {
                    // Process may exit or be unreadable while we scan.
                } finally {
                    if (in != null) {
                        try {
                            in.close();
                        } catch (Throwable ignored) {
                        }
                    }
                }
            }
        }
        fridaServerState = found ? 1 : 0;
        return found;
    }

    /** ART creates no JDWP thread for a non-debuggable release app. */
    private static boolean hasJdwpThread() {
        int cached = jdwpThreadState;
        if (cached != -1) {
            return cached == 1;
        }
        boolean found = false;
        final String jdwp = ParallaxHuYaarBhai.z(774100401, 162, 207, 25, 77);
        final String statName = ParallaxHuYaarBhai.z(775100501, 208, 39, 89, 172);
        File tasks = new File(ParallaxHuYaarBhai.z(776100601, 80, 139, 112, 28, 229, 153, 49, 21, 54, 204, 252, 41, 53, 52, 162));
        File[] entries = tasks.listFiles();
        if (entries != null) {
            for (File entry : entries) {
                String name = entry.getName();
                if (name.isEmpty() || !Character.isDigit(name.charAt(0))) {
                    continue;
                }
                BufferedReader reader = null;
                try {
                    reader = new BufferedReader(new FileReader(new File(entry, statName)));
                    String line = reader.readLine();
                    if (line != null) {
                        int open = line.indexOf('(');
                        int close = line.lastIndexOf(')');
                        if (open >= 0 && close > open
                                && jdwp.equalsIgnoreCase(line.substring(open + 1, close))) {
                            found = true;
                            break;
                        }
                    }
                } catch (Throwable ignored) {
                    // Thread may disappear while we scan.
                } finally {
                    if (reader != null) {
                        try {
                            reader.close();
                        } catch (Throwable ignored) {
                        }
                    }
                }
            }
        }
        jdwpThreadState = found ? 1 : 0;
        return found;
    }

    private static boolean hasKnownHookClasses() {
        final String[] classes = {
                ParallaxHuYaarBhai.z(101234567, 23, 152, 64, 45, 37, 241, 154, 234, 194, 196, 139, 73, 181, 192, 235, 178, 122, 101, 81, 145, 135, 194, 196, 156, 225, 173, 110, 165, 255, 145, 174, 13, 54, 166, 185),
                ParallaxHuYaarBhai.z(202345678, 112, 50, 119, 89, 155, 243, 16, 40, 169, 109, 175, 210, 64, 85, 104, 183, 89, 24, 22, 36, 88, 215, 137, 72, 188, 238, 132, 15, 112, 75, 68, 186, 46, 91, 240, 190),
                ParallaxHuYaarBhai.z(303456789, 217, 195, 34, 217, 242, 253, 144, 39, 158, 57, 204, 42, 239, 189, 249, 243, 110, 223, 220, 190, 253, 145, 46, 61, 111, 46),
                ParallaxHuYaarBhai.z(404567890, 165, 30, 70, 88, 103, 51, 35, 13, 7, 115, 139, 247, 60, 99, 59, 182, 20, 190, 68, 95, 150, 36, 224, 227, 4, 97, 38),
                ParallaxHuYaarBhai.z(505678901, 195, 172, 149, 102, 215, 30, 77, 2, 51, 42, 118, 183, 4, 121, 183, 163, 229, 180, 238, 20)
        };
        ClassLoader loader = ParallaxBhaiya.class.getClassLoader();
        for (String name : classes) {
            try {
                Class.forName(name, false, loader);
                return true;
            } catch (Throwable ignored) {
            }
        }
        return false;
    }

    private static boolean hasHookMarkerInMaps() {
        final String[] markers = {
                ParallaxHuYaarBhai.z(707890123, 223, 78, 201, 92, 47, 59, 154, 94, 65, 219, 212),
                ParallaxHuYaarBhai.z(808901234, 72, 80, 205, 61, 141, 146, 92, 239, 119, 3, 201, 229, 48, 20, 13),
                ParallaxHuYaarBhai.z(909012345, 227, 131, 109, 245, 148, 111),
                ParallaxHuYaarBhai.z(110123456, 157, 213, 111, 18, 154, 241, 101),
                ParallaxHuYaarBhai.z(220234567, 107, 194, 17, 156),
                ParallaxHuYaarBhai.z(330345678, 64, 214, 194, 55, 87, 80, 29),
                ParallaxHuYaarBhai.z(440456789, 58, 196, 149, 175, 53, 251, 241, 7),
                ParallaxHuYaarBhai.z(550567890, 172, 107, 40, 136, 49),
                ParallaxHuYaarBhai.z(660678901, 49, 107, 54, 7),
                ParallaxHuYaarBhai.z(777100701, 60, 214, 161, 35, 32, 22, 97, 141, 159, 221, 236),
                ParallaxHuYaarBhai.z(778100801, 90, 34, 251, 195, 104, 118, 35, 61, 247),
                ParallaxHuYaarBhai.z(779100901, 97, 134, 61, 55, 165, 182, 3, 182, 126),
                ParallaxHuYaarBhai.z(780101001, 157, 243, 72, 187, 251, 3, 5, 92, 222, 167)
        };
        try (BufferedReader reader = new BufferedReader(new FileReader(
                ParallaxHuYaarBhai.z(606789012, 69, 162, 151, 37, 147, 199, 39, 167, 123, 199, 118, 78, 224, 248, 40)))) {
            String line;
            while ((line = reader.readLine()) != null) {
                String value = lower(line);
                for (String marker : markers) {
                    if (value.contains(marker)) return true;
                }
            }
        } catch (Throwable ignored) {
        }
        return false;
    }

    private static boolean isVirtualEnvironment() {
        if ("1".equals(readProperty(
                ParallaxHuYaarBhai.z(675763901, 135, 15, 113, 206, 167, 13, 227, 178, 220, 254, 83, 10, 173, 166)))) {
            return true;
        }

        String hardware = lower(Build.HARDWARE);
        if (contains(hardware,
                ParallaxHuYaarBhai.z(187500931, 126, 164, 169, 139, 248, 125, 42, 244),
                ParallaxHuYaarBhai.z(517674022, 108, 176, 95, 61, 251, 174))) {
            return true;
        }

        int hints = 0;
        if (contains(lower(Build.FINGERPRINT),
                ParallaxHuYaarBhai.z(1538747612, 153, 1, 53, 100, 155, 71, 92),
                ParallaxHuYaarBhai.z(1493875674, 182, 143, 66, 74, 237, 84, 55, 96))) hints++;
        if (contains(lower(Build.MODEL),
                ParallaxHuYaarBhai.z(1493875674, 182, 143, 66, 74, 237, 84, 55, 96),
                ParallaxHuYaarBhai.z(1377800929, 34, 145, 116, 204, 12, 122, 209, 240, 61, 174))) hints++;
        if (contains(lower(Build.PRODUCT),
                ParallaxHuYaarBhai.z(1377800929, 34, 145, 116, 204, 12, 122, 209, 240, 61, 174),
                ParallaxHuYaarBhai.z(215503132, 78, 167, 93, 151))) hints++;
        if (lower(Build.BRAND).startsWith(
                ParallaxHuYaarBhai.z(1538747612, 153, 1, 53, 100, 155, 71, 92))
                && lower(Build.DEVICE).startsWith(
                ParallaxHuYaarBhai.z(1538747612, 153, 1, 53, 100, 155, 71, 92))) {
            hints += 2;
        }
        return hints >= 3;
    }

    private static String readProperty(String key) {
        try {
            Class<?> c = Class.forName(ParallaxHuYaarBhai.z(
                    494759633, 237, 141, 94, 158, 135, 249, 157, 169, 144, 70, 84,
                    188, 235, 16, 229, 60, 186, 175, 70, 173, 236, 142, 75, 38, 215, 202, 239));
            java.lang.reflect.Method m = c.getDeclaredMethod(
                    ParallaxHuYaarBhai.z(843257123, 116, 215, 50), String.class);
            Object v = m.invoke(null, key);
            return v instanceof String ? (String) v : "";
        } catch (Throwable ignored) {
            return "";
        }
    }

    private static String lower(String s) {
        return s == null ? "" : s.toLowerCase(Locale.US);
    }

    private static boolean contains(String value, String... needles) {
        for (String needle : needles) if (value.contains(needle)) return true;
        return false;
    }
}
