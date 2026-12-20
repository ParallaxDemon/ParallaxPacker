package com.parallax.keystore;

import android.os.Build;
import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.platform.app.InstrumentationRegistry;
import com.parallax.keystore.exceptions.HardwareUnavailableException;
import com.parallax.parallax.AppData;
import org.junit.Test;
import org.junit.runner.RunWith;

import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;

import static org.junit.Assert.*;

@RunWith(AndroidJUnit4.class)
public class CompatibilityTest {
    @Test public void facadeReportsPlatformFloorAndRefusesUnverifiableKeys() {
        assertEquals(Build.VERSION.SDK_INT >= 23, AppData.supportedApi());
        AppData facade = new AppData(InstrumentationRegistry.getInstrumentation().getTargetContext(),
                KeyPolicy.HARDWARE_REQUIRED);
        if (Build.VERSION.SDK_INT < 23) {
            ExecutionException failure = assertThrows(ExecutionException.class,
                    () -> facade.saveNote(new byte[]{1}).get(10, TimeUnit.SECONDS));
            assertTrue(failure.getCause() instanceof HardwareUnavailableException);
        }
        assertThrows(IllegalArgumentException.class, () -> facade.signChallenge(new byte[15]));
        assertThrows(IllegalArgumentException.class, () -> facade.saveNote(new byte[1024 * 1024 + 1]));
    }
}
