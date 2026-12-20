package com.parallax.parallax;

import com.parallax.parallax.config.ShellConfig;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import java.util.HashMap;
import java.util.Map;
import java.util.UUID;

import static org.junit.Assert.*;

public class SigningIdentityTest {
    @Rule public TemporaryFolder folder = new TemporaryFolder();

    @Test public void noBundledSigningFallback() {
        assertThrows(IllegalArgumentException.class, () -> ShellConfig.resolveSigning(null, Map.of()));
        assertNull(getClass().getResource("/assets/ParallaxFather.jks"));
        assertNull(getClass().getResource("/assets/parallax.jks"));
    }

    @Test public void externalIdentityAndRedaction() throws Exception {
        String secret = UUID.randomUUID().toString();
        Map<String, String> env = new HashMap<>();
        env.put("ANDROID_KEY_ALIAS", "external");
        env.put("ANDROID_KEYSTORE_PATH", folder.newFile().getAbsolutePath());
        env.put("ANDROID_KEYSTORE_PASSWORD", secret);
        env.put("ANDROID_KEY_PASSWORD", secret);
        ShellConfig.SignatureConfig identity = ShellConfig.resolveSigning(null, env);
        assertEquals("external", identity.getAlias());
        identity.setStorePassword(secret);
        assertFalse(identity.toString().contains(secret));
        assertThrows(IllegalArgumentException.class, () -> ShellConfig.resolveSigning(identity, env));
    }
}
