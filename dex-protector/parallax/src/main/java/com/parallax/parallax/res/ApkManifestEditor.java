package com.parallax.parallax.res;

import com.parallax.parallax.util.IoUtils;
import com.wind.meditor.core.FileProcesser;
import com.wind.meditor.property.AttributeItem;
import com.wind.meditor.property.ModificationProperty;
import com.wind.meditor.utils.NodeValue;

import pxb.android.axml.AxmlParser;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * @author parallax
 */
public class ApkManifestEditor {
    /**
     * Write app name to xml
     */
    public static void writeApplicationName(String inManifestFile, String outManifestFile, String newApplicationName){
        ModificationProperty property = new ModificationProperty();
        property.addApplicationAttribute(new AttributeItem(NodeValue.Application.NAME,newApplicationName));

        FileProcesser.processManifestFile(inManifestFile, outManifestFile, property);

    }

    /**
     * Write appComponentFactory to xml
     */
    public static void writeAppComponentFactory(String inManifestFile, String outManifestFile, String newComponentFactory){
        ModificationProperty property = new ModificationProperty();
        property.addApplicationAttribute(new AttributeItem("appComponentFactory",newComponentFactory));

        FileProcesser.processManifestFile(inManifestFile, outManifestFile, property);

    }

    /**
     * Write debuggable field
     */
    public static void writeDebuggable(String inManifestFile, String outManifestFile, String debuggable){
        ModificationProperty property = new ModificationProperty();
        property.addApplicationAttribute(new AttributeItem("debuggable",debuggable));

        FileProcesser.processManifestFile(inManifestFile, outManifestFile, property);

    }

    /**
     * Get AndroidManifest.xml attr value
     * @param file AndroidManifest.xml file
     * @param tag tag name
     * @param ns namespace
     * @param attrName attr name
     * @return
     */
    public static String getAttributeValue(String file, String tag, String ns, String attrName){
        byte[] axmlData = IoUtils.readFile(file);
        AxmlParser axmlParser = new AxmlParser(axmlData);
        try {
            while (axmlParser.next() != AxmlParser.END_FILE) {
                if (axmlParser.getAttrCount() != 0) {
                     if(!axmlParser.getName().equals(tag)) {
                         continue;
                     }
                }

                for (int i = 0; i < axmlParser.getAttrCount(); i++) {

                    if (ns == null || axmlParser.getNamespacePrefix().equals(ns)) {

                        if(axmlParser.getAttrName(i).equals(attrName)) {
                            return (String) axmlParser.getAttrValue(i);
                        }
                    }
                }
            }
        } catch (Exception e) {
            e.printStackTrace();
        }
        return null;
    }

    /**
     * Get android:name value from AndroidManifest.xml
     */
    public static String getApplicationName(String file) {
        String attributeValue = getAttributeValue(file, "application", "android", "name");

        attributeValue = attributeValue == null ? getAttributeValue(file, "application", "dist", "name") : attributeValue;

        /*
         * xmlns:android="http://schemas.android.com/apk/res/android" xmlns:n1="http://schemas.android.com/apk/distribution"
         * The result parsed by ManifestEditor seems to have an issue, as it recognizes Android as n1 when there are
         * two namespaces in the manifest file at the same time
         * */

        /*
         * xmlns:android="http://schemas.android.com/apk/res/android" xmlns:n1="http://schemas.android.com/apk/distribution"
         * ManifestEditor 解析的结果似乎是存在问题的，当清单文件中同时存在两个命名空间时它会把 android 识别为 n1
         * */
        attributeValue = attributeValue == null ? getAttributeValue(file, "application", null,"name") : attributeValue;

        return attributeValue;
    }

    /**
     * Get android:appComponentFactory value from AndroidManifest.xml
     */
    public static String getAppComponentFactory(String file) {
        String attributeValue = getAttributeValue(file, "application", "android", "appComponentFactory");

        attributeValue = attributeValue == null ? getAttributeValue(file, "application", "android", "appComponentFactory") : attributeValue;

        attributeValue = attributeValue == null ? getAttributeValue(file, "application", null,"appComponentFactory") : attributeValue;

        return attributeValue;
    }

    public static String getPackageName(String file) {
        return getAttributeValue(file,"manifest","android","package");
    }

    private static final Set<String> CLASS_TAGS = new HashSet<>(Arrays.asList(
            "application", "activity", "activity-alias", "service",
            "receiver", "provider", "instrumentation"));
    private static final Set<String> CLASS_ATTRIBUTES = new HashSet<>(Arrays.asList(
            "name", "appComponentFactory", "backupAgent",
            "manageSpaceActivity", "zygotePreloadName"));

    /** Collect every class referenced by android:name in the binary manifest. */
    public static List<String> collectComponentClassNames(String file) {
        List<String> result = new ArrayList<>();
        byte[] axmlData = IoUtils.readFile(file);
        AxmlParser parser = new AxmlParser(axmlData);
        try {
            while (parser.next() != AxmlParser.END_FILE) {
                if (parser.getAttrCount() == 0 || !CLASS_TAGS.contains(parser.getName())) {
                    continue;
                }
                for (int i = 0; i < parser.getAttrCount(); i++) {
                    if (!CLASS_ATTRIBUTES.contains(parser.getAttrName(i))) {
                        continue;
                    }
                    Object value = parser.getAttrValue(i);
                    if (value instanceof String && !((String) value).trim().isEmpty()) {
                        result.add(((String) value).trim());
                    }
                }
            }
        } catch (Exception e) {
            // A manifest we cannot parse must not abort protection: the default
            // exclusion list still applies and the app keeps its original code.
            System.out.println("[parallax] manifest class scan skipped: " + e.getMessage());
        }
        return result;
    }

}
