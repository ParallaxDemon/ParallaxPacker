package com.parallax.parallax;

import com.parallax.parallax.config.ProtectRules;

import org.junit.Assert;
import org.junit.Test;

import java.util.Collections;

/** Compatibility rules must never be lost when a user supplies custom rules. */
public class ProtectRulesTest {

    @Test
    public void testUserRulesMergeWithBuiltInRules() {
        ProtectRules.reset();
        ProtectRules rules = ProtectRules.getInstance();

        Assert.assertTrue(rules.matchRules("Landroid/app/Activity;"));

        rules.setExcludeRules(new String[]{"Lcom/example/Internal;"});
        Assert.assertTrue(rules.matchRules("Lcom/example/Internal;"));
        Assert.assertTrue(rules.matchRules("Landroid/app/Activity;"));
        Assert.assertTrue(rules.matchRules("Lkotlin/jvm/internal/Intrinsics;"));
    }

    @Test
    public void testExactClassRuleCoversRelativeNamesAndInnerClasses() {
        ProtectRules.reset();
        ProtectRules rules = ProtectRules.getInstance();
        rules.addExactClasses(Collections.singletonList(".Main"), "com.example.app");

        Assert.assertTrue(rules.matchRules("Lcom/example/app/Main;"));
        Assert.assertTrue(rules.matchRules("Lcom/example/app/Main$Helper;"));
        Assert.assertFalse(rules.matchRules("Lcom/example/app/MainActivity;"));
    }

    @Test
    public void testInvalidRegexDoesNotBreakProtection() {
        ProtectRules.reset();
        ProtectRules rules = ProtectRules.getInstance();
        rules.addExcludeRules(new String[]{"[unclosed"});
        Assert.assertFalse(rules.matchRules("Lcom/example/Any;"));
        Assert.assertTrue(rules.matchRules("Landroid/app/Activity;"));
    }

    @Test
    public void testResetClearsUserRulesOnly() {
        ProtectRules.reset();
        ProtectRules rules = ProtectRules.getInstance();
        rules.setExcludeRules(new String[]{"Lcom/example/Only;"});
        Assert.assertTrue(rules.matchRules("Lcom/example/Only;"));
        ProtectRules.reset();
        Assert.assertFalse(rules.matchRules("Lcom/example/Only;"));
        Assert.assertTrue(rules.matchRules("Lcom/google/gson/Gson;"));
    }
}
