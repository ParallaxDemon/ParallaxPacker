package com.parallax.keystore;

import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.filters.SdkSuppress;
import androidx.test.platform.app.InstrumentationRegistry;

import com.parallax.keystore.exceptions.HardwareUnavailableException;
import com.parallax.keystore.exceptions.KeystoreSecurityException;

import org.junit.Assume;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;

import java.util.Arrays;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

/**
 * Provider-reported levels on emulators are not physical hardware evidence. Tests are skipped on
 * devices that cannot satisfy the strict hardware policy — never silently downgraded to software.
 */
@RunWith(AndroidJUnit4.class)
@SdkSuppress(minSdkVersion = 23)
public class HardwareKeyManagerInstrumentedTest {
    private HardwareKeyManager manager;

    @Before
    public void setUp() {
        manager = new HardwareKeyManager(
                InstrumentationRegistry.getInstrumentation().getTargetContext());
    }

    private String uniqueName(String suffix) {
        return "test." + suffix + "." + System.nanoTime();
    }

    @Test
    public void generatedKeyIsNonExportableAndHardwareBacked() {
        Assume.assumeTrue("API 23+ required", HardwareKeyManager.canVerifyHardwareLevel());
        String name = uniqueName("export");
        try {
            ManagedKey key = manager.generateKey(name, KeyRole.AEAD);
            assertTrue(key.exportResistanceVerified());
            assertTrue(key.securityLevel().isHardwareBacked());
            assertNotNull(key.keystoreAlias());
            assertEquals(1, key.version());
        } catch (HardwareUnavailableException e) {
            Assume.assumeNoException("No hardware-backed keystore on this device", e);
        } finally {
            manager.destroy(name);
        }
    }

    @Test
    public void aeadRoundTripAndAadBinding() {
        String name = uniqueName("aead");
        try {
            manager.generateKey(name, KeyRole.AEAD);
            byte[] plaintext = "hardware-isolated payload".getBytes(java.nio.charset.StandardCharsets.UTF_8);
            byte[] aad = new byte[] { 1, 2, 3, 4 };
            EncryptedEnvelope envelope = manager.encrypt(name, plaintext, aad);
            assertArrayEquals(plaintext, manager.decrypt(envelope, aad));
            assertFalse("AAD change must break authentication",
                    Arrays.equals(plaintext, safeDecrypt(envelope, new byte[] { 4, 3, 2, 1 })));
        } catch (HardwareUnavailableException e) {
            Assume.assumeNoException(e);
        } finally {
            manager.destroy(name);
        }
    }

    private byte[] safeDecrypt(EncryptedEnvelope envelope, byte[] aad) {
        try {
            return manager.decrypt(envelope, aad);
        } catch (KeystoreSecurityException e) {
            return null;
        }
    }

    @Test
    public void signatureAndRotationKeepOldVersionsUsable() {
        String name = uniqueName("sign");
        try {
            manager.generateKey(name, KeyRole.SIGNING);
            byte[] data = new byte[] { 9, 8, 7, 6 };
            byte[] oldSignature = manager.sign(name, data);
            assertTrue(manager.verify(name, data, oldSignature));

            ManagedKey rotated = manager.rotate(name, KeyRole.SIGNING);
            assertEquals(2, rotated.version());
            assertTrue(manager.verify(name, data, oldSignature));
            byte[] newSignature = manager.sign(name, data);
            assertTrue(manager.verify(name, data, newSignature));
            assertFalse(manager.verify(name, new byte[] { 1 }, oldSignature));
        } catch (HardwareUnavailableException e) {
            Assume.assumeNoException(e);
        } finally {
            manager.destroy(name);
        }
    }

    @Test
    public void strongBoxOnlyFailsExplicitlyWhenUnsupported() {
        boolean supported = android.os.Build.VERSION.SDK_INT >= 31 && HardwareKeyManager.isStrongBoxSupported(
                InstrumentationRegistry.getInstrumentation().getTargetContext());
        HardwareKeyManager strict = new HardwareKeyManager(
                InstrumentationRegistry.getInstrumentation().getTargetContext(),
                KeyPolicy.strongBoxOnly());
        String name = uniqueName("strongbox");
        try {
            ManagedKey key = strict.generateKey(name, KeyRole.AEAD);
            assertTrue(supported);
            assertEquals(KeySecurityLevel.STRONG_BOX, key.securityLevel());
        } catch (HardwareUnavailableException expected) {
            if (supported) throw expected;
            assertTrue(expected.getMessage().toLowerCase().contains("strongbox"));
        } finally {
            strict.destroy(name);
        }
    }

    @Test
    @SdkSuppress(minSdkVersion = 24)
    public void attestationChainIsAvailableForPublicInspection() {
        Assume.assumeTrue("Hardware attestation feature unavailable",
                InstrumentationRegistry.getInstrumentation().getTargetContext().getPackageManager()
                        .hasSystemFeature("android.hardware.hardware_keystore"));
        String name = uniqueName("attest");
        try {
            byte[] challenge = com.parallax.keystore.attestation.ClientAttestor.newChallenge();
            assertTrue(manager.enroll(name, challenge).certificateChainDer().size() >= 2);
            assertTrue(manager.attestationChainDer(name).size() >= 2);
            assertFalse(manager.publicKeyDer(name).length == 0);
        } catch (HardwareUnavailableException e) {
            Assume.assumeNoException(e);
        } finally {
            manager.destroy(name);
        }
    }
}
