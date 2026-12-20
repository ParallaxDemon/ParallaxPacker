package com.parallax.keystore;

import org.junit.Test;
import com.parallax.keystore.exceptions.HardwareUnavailableException;
import static org.junit.Assert.assertThrows;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

public class KeyPolicyTest {
    @Test public void verifyEveryReportedTierAgainstProductionPolicies() {
        for (KeySecurityLevel level : KeySecurityLevel.values()) {
            for (KeyPolicy policy : new KeyPolicy[]{KeyPolicy.TEE_REQUIRED, KeyPolicy.STRONGBOX_REQUIRED,
                    KeyPolicy.HARDWARE_REQUIRED, KeyPolicy.STRONGBOX_PREFERRED_WITH_TEE_FALLBACK}) {
                boolean accept = policy == KeyPolicy.TEE_REQUIRED ? level == KeySecurityLevel.TRUSTED_ENVIRONMENT
                        : policy == KeyPolicy.STRONGBOX_REQUIRED ? level == KeySecurityLevel.STRONG_BOX
                        : level != KeySecurityLevel.UNKNOWN && level != KeySecurityLevel.SOFTWARE;
                if (accept) policy.verifyBacking(level);
                else assertThrows(HardwareUnavailableException.class, () -> policy.verifyBacking(level));
            }
        }
    }

    @Test public void exactTeeCannotRequestStrongBoxOrSoftware() {
        assertFalse(KeyPolicy.TEE_REQUIRED.preferStrongBox());
        assertFalse(KeyPolicy.TEE_REQUIRED.allowTeeFallback());
        assertFalse(KeyPolicy.TEE_REQUIRED.requireStrongBox());
        assertThrows(IllegalArgumentException.class,
                () -> KeyPolicy.builder().requireTee(true).requireStrongBox(true).build());
        assertThrows(IllegalArgumentException.class,
                () -> KeyPolicy.builder().requireTee(true).rejectSoftwareBacked(false).build());
    }

    @Test public void timedAuthenticationRequiresHardwareAndBoundedWindow() {
        KeyPolicy p = KeyPolicy.builder().requireUserAuthentication(true)
                .userAuthenticationValiditySeconds(15).build();
        p.verifyAuthentication(true, true, 15);
        p.verifyAuthentication(true, true, 1);
        assertThrows(HardwareUnavailableException.class, () -> p.verifyAuthentication(false, true, 15));
        assertThrows(HardwareUnavailableException.class, () -> p.verifyAuthentication(true, false, 15));
        for (int duration : new int[]{-1, 0, 16, Integer.MAX_VALUE})
            assertThrows(HardwareUnavailableException.class, () -> p.verifyAuthentication(true, true, duration));
    }

    @Test public void hardwarePresetsHaveDistinctRequestsAndNeverAllowSoftware() {
        assertFalse(KeyPolicy.HARDWARE_REQUIRED.preferStrongBox());
        assertTrue(KeyPolicy.STRONGBOX_PREFERRED_WITH_TEE_FALLBACK.preferStrongBox());
        assertFalse(KeyPolicy.STRONGBOX_REQUIRED.allowTeeFallback());
        for (KeyPolicy policy : new KeyPolicy[] {KeyPolicy.HARDWARE_REQUIRED,
                KeyPolicy.STRONGBOX_PREFERRED_WITH_TEE_FALLBACK, KeyPolicy.STRONGBOX_REQUIRED}) {
            assertTrue(policy.rejectSoftwareBacked());
            assertTrue(policy.requireHardwareBacked());
        }
    }
    @Test
    public void hardwareOnlyRejectsSoftware() {
        KeyPolicy policy = KeyPolicy.hardwareOnly();
        assertTrue(policy.requireHardwareBacked());
        assertTrue(policy.rejectSoftwareBacked());
        assertTrue(policy.allowTeeFallback());
        assertFalse(policy.requireStrongBox());
    }

    @Test
    public void strongBoxOnlyDisablesTeeFallback() {
        KeyPolicy policy = KeyPolicy.strongBoxOnly();
        assertTrue(policy.requireStrongBox());
        assertFalse(policy.allowTeeFallback());
    }

    @Test
    public void attestationPolicyRequiresAttestation() {
        assertTrue(KeyPolicy.hardwareOnlyWithAttestation().requireAttestation());
    }

    @Test(expected = IllegalArgumentException.class)
    public void contradictoryPolicyIsRejected() {
        KeyPolicy.builder().requireStrongBox(true).requireHardwareBacked(false).build();
    }

    @Test(expected = IllegalArgumentException.class)
    public void nonPositiveAuthenticationValidityIsRejected() {
        KeyPolicy.builder().requireUserAuthentication(true)
                .userAuthenticationValiditySeconds(0).build();
    }

    @Test
    public void testOnlyPolicyIsExplicit() {
        KeyPolicy policy = KeyPolicy.softwareAllowedForLocalTestsOnly();
        assertFalse(policy.requireHardwareBacked());
        assertFalse(policy.rejectSoftwareBacked());
    }
}
