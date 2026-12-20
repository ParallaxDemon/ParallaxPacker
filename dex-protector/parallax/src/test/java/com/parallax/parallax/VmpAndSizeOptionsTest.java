package com.parallax.parallax;

import com.parallax.parallax.builder.AndroidPackage;
import com.parallax.parallax.builder.Apk;
import com.parallax.parallax.config.Const;

import org.junit.Assert;
import org.junit.Test;

/** Multi-layer VMP flags and size-reduction defaults. */
public class VmpAndSizeOptionsTest {

    @Test
    public void testNewOptionNames() {
        Assert.assertEquals("vmp", Const.OPTION_VMP_LONG);
        Assert.assertEquals("vmp-strict", Const.OPTION_VMP_STRICT_LONG);
        Assert.assertEquals("include-all-abi", Const.OPTION_INCLUDE_ALL_ABI_LONG);
        Assert.assertEquals("no-compress-dex", Const.OPTION_NO_COMPRESS_DEX_LONG);
        Assert.assertEquals("vm-protect.jar", Const.ASSET_VMP_JAR);
    }

    @Test
    public void testSizeDefaults() {
        AndroidPackage pkg = new Apk.Builder().filePath("in.apk").build();
        Assert.assertFalse(pkg.isIncludeAllAbi());
        Assert.assertTrue(pkg.isCompressDex());
        Assert.assertFalse(pkg.isHollowMethods());
        Assert.assertFalse(pkg.isVmpEnabled());
        Assert.assertFalse(pkg.isVmpStrict());
        Assert.assertEquals(0, pkg.getVmpMinCoverage());
    }
}
