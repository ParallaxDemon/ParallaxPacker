package com.parallax.parallax;

import com.parallax.parallax.config.Const;
import com.parallax.parallax.config.ShellConfig;

import org.junit.Assert;
import org.junit.Test;

/** Verifies the advanced hardening flags survive config serialization. */
public class ConfigRiskFlagsTest {

    @Test
    public void testFlagBitsAreDistinct() {
        Assert.assertEquals(1, Const.FLAG_DISABLE_FRIDA_DETECT);
        Assert.assertEquals(2, Const.FLAG_DISABLE_CRC_DETECT);
        Assert.assertEquals(4, Const.FLAG_DISABLE_ANTI_DEBUG);
        Assert.assertEquals(8, Const.FLAG_DISABLE_ANTI_ANALYSIS);
        Assert.assertEquals(16, Const.FLAG_DISABLE_ANTI_DUMP);
        Assert.assertEquals(32, Const.FLAG_DISABLE_PTRACE_GUARD);
        Assert.assertEquals(63, Const.FLAG_DISABLE_ALL_HARDENING);
        Assert.assertEquals(64, Const.FLAG_STRICT_CHECKS);
    }

    @Test
    public void testRiskFlagsSerializedIntoShellConfig() {
        ShellConfig config = ShellConfig.getInstance();
        int previousFlags = config.getRiskCheckFlags();
        String previousPackage = config.getShellPackageName();
        try {
            // toJson() derives the JNI class name from the shell package.
            config.init("com.example.shell");
            config.setRiskCheckFlags(Const.FLAG_DISABLE_ANTI_ANALYSIS
                    | Const.FLAG_DISABLE_ANTI_DUMP);
            String json = config.toJson();
            Assert.assertTrue(json.contains("\"risk_check_flags\":24"));
        } finally {
            config.setRiskCheckFlags(previousFlags);
            config.setShellPackageName(previousPackage);
        }
    }
}
