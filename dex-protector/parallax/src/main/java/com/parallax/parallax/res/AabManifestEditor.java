package com.parallax.parallax.res;

import com.android.aapt.Resources;

import java.io.FileInputStream;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * @author parallax
 */
public class AabManifestEditor {

    public static void writeApplicationExtractNativeLibs(String inManifestFile, String outManifestFile, String newExtractNativeLibs) {
        try {
            AndroidResourcesEditor.putAttribute(inManifestFile, outManifestFile,
                    "application",
                    AndroidResourcesEditor.EXTRACT_NATIVE_LIBS_ATTRIBUTE_NAME,
                    newExtractNativeLibs);
        }
        catch (Exception e) {
            e.printStackTrace();
        }
    }
    /**
     * Write app name to xml
     */
    public static void writeApplicationName(String inManifestFile, String outManifestFile, String newApplicationName) {
        try {
            AndroidResourcesEditor.putAttribute(inManifestFile, outManifestFile,
                    "application",
                    AndroidResourcesEditor.NAME_ATTRIBUTE_NAME,
                    newApplicationName);
        }
        catch (Exception e) {
            e.printStackTrace();
        }
    }

    /**
     * Write appComponentFactory to xml
     */
    public static void writeAppComponentFactory(String inManifestFile, String outManifestFile, String newComponentFactory){
        try {
            AndroidResourcesEditor.putAttribute(inManifestFile, outManifestFile,
                    "application",
                    AndroidResourcesEditor.APP_COMPONENT_FACTORY_ATTRIBUTE_NAME,
                    newComponentFactory);
        }
        catch (Exception e) {
            e.printStackTrace();
        }
    }

    /**
     * Write debuggable field
     */
    public static void writeDebuggable(String inManifestFile, String outManifestFile, String debuggable){
        try {
            AndroidResourcesEditor.putAttribute(inManifestFile, outManifestFile,
                    "application",
                    AndroidResourcesEditor.DEBUGGABLE_ATTRIBUTE_NAME,
                    debuggable);
        }
        catch (Exception e) {
            e.printStackTrace();
        }
    }

    /**
     * Get AndroidManifest.xml attr value
     * @param file AndroidManifest.xml file
     */
    public static String getAttributeValue(String file, String elementName, String attrName) {
        try {
            return AndroidResourcesEditor.getAttributeValue(file, elementName, attrName);
        }
        catch (Exception e) {
            e.printStackTrace();
        }
        return null;
    }

    /**
     * Get android:name value from AndroidManifest.xml
     */
    public static String getApplicationName(String file) {
        return getAttributeValue(file, "application", AndroidResourcesEditor.NAME_ATTRIBUTE_NAME);
    }

    /**
     * Get android:appComponentFactory value from AndroidManifest.xml
     */
    public static String getAppComponentFactory(String file) {
        return getAttributeValue(file, "application", AndroidResourcesEditor.APP_COMPONENT_FACTORY_ATTRIBUTE_NAME);
    }

    public static String getPackageName(String file) {
        return getAttributeValue(file,"manifest", "package");
    }

    private static final Set<String> CLASS_TAGS = new HashSet<>(Arrays.asList(
            "application", "activity", "activity-alias", "service",
            "receiver", "provider", "instrumentation"));
    private static final Set<String> CLASS_ATTRIBUTES = new HashSet<>(Arrays.asList(
            "name", "appComponentFactory", "backupAgent",
            "manageSpaceActivity", "zygotePreloadName"));

    /** Collect every class referenced by android:name in a protobuf AAB manifest. */
    public static List<String> collectComponentClassNames(String file) {
        List<String> result = new ArrayList<>();
        try (FileInputStream in = new FileInputStream(file)) {
            Resources.XmlNode node = Resources.XmlNode.parseFrom(in);
            collectFromNode(node, result);
        } catch (Exception e) {
            System.out.println("[parallax] AAB manifest class scan skipped: " + e.getMessage());
        }
        return result;
    }

    private static void collectFromNode(Resources.XmlNode node, List<String> out) {
        if (node == null) {
            return;
        }
        Resources.XmlElement.Builder element = Resources.XmlNode.newBuilder(node).getElementBuilder();
        if (element != null && CLASS_TAGS.contains(element.getName())) {
            for (Resources.XmlAttribute.Builder attr : element.getAttributeBuilderList()) {
                if (CLASS_ATTRIBUTES.contains(attr.getName())) {
                    String value = attr.getValue();
                    if (value != null && !value.trim().isEmpty()) {
                        out.add(value.trim());
                    }
                }
            }
        }
        if (element != null) {
            for (Resources.XmlNode.Builder child : element.getChildBuilderList()) {
                collectFromNode(child.build(), out);
            }
        }
    }
}
