// Build-time policy for the offline Android preview. No Android runtime dependency.
import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashSet;
import java.util.Set;
import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilderFactory;
import org.w3c.dom.Element;
import org.xml.sax.SAXException;
import org.xml.sax.helpers.DefaultHandler;

public final class CheckAndroidManifest {
    private static final String ANDROID = "http://schemas.android.com/apk/res/android";
    private static final String APP = "app.sealed.mobile";
    private static final String NETWORK = "android.permission.ACCESS_NETWORK_STATE";
    private static final String RECEIVER = APP + ".DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION";
    private static final int LIMIT = 1024 * 1024;

    private static void require(boolean ok) {
        if (!ok) throw new IllegalArgumentException();
    }

    private static void check(InputStream input, boolean packaged) throws Exception {
        byte[] xml = input.readNBytes(LIMIT + 1);
        require(xml.length > 0 && xml.length <= LIMIT);
        var factory = DocumentBuilderFactory.newDefaultNSInstance();
        factory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
        factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "");
        factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_SCHEMA, "");
        var parser = factory.newDocumentBuilder();
        parser.setErrorHandler(new DefaultHandler()); // Never echo manifest contents.
        var root = parser.parse(new ByteArrayInputStream(xml)).getDocumentElement();
        require(root.getTagName().equals("manifest") && root.getNamespaceURI() == null);
        require(APP.equals(root.getAttribute("package")) || (!packaged && !root.hasAttribute("package")));

        var requested = new HashSet<String>();
        boolean declared = false;
        boolean application = false;
        var nodes = root.getElementsByTagName("*");
        for (int i = 0; i < nodes.getLength(); i++) {
            Element e = (Element) nodes.item(i);
            String tag = e.getLocalName();
            if (!tag.equals("application") && !tag.startsWith("uses-permission") &&
                !tag.startsWith("permission")) continue;
            require(e.getNamespaceURI() == null && e.getParentNode() == root);
            if (tag.equals("application")) {
                require(!application);
                application = true;
                for (String key : Set.of("allowBackup", "fullBackupContent", "usesCleartextTraffic"))
                    require("false".equals(e.getAttributeNS(ANDROID, key)));
                for (String key : Set.of("dataExtractionRules", "backupAgent", "networkSecurityConfig"))
                    require(!e.hasAttributeNS(ANDROID, key));
                continue;
            }
            // Only ordinary permission elements. SDK-specific aliases and
            // attributes such as maxSdkVersion require a separate review.
            boolean declaration = tag.equals("permission");
            require(declaration || tag.equals("uses-permission"));
            var attrs = e.getAttributes();
            for (int j = 0; j < attrs.getLength(); j++) {
                var a = attrs.item(j);
                if (XMLConstants.XMLNS_ATTRIBUTE_NS_URI.equals(a.getNamespaceURI())) continue;
                require(ANDROID.equals(a.getNamespaceURI()) && (a.getLocalName().equals("name") ||
                        (declaration && a.getLocalName().equals("protectionLevel"))));
            }
            String name = e.getAttributeNS(ANDROID, "name");
            if (declaration) {
                require(!declared && name.equals(RECEIVER));
                require(e.getAttributeNS(ANDROID, "protectionLevel").matches("signature|2|0x0{0,7}2"));
                declared = true;
            } else {
                require((name.equals(NETWORK) || name.equals(RECEIVER)) && requested.add(name));
            }
        }
        require(application && requested.contains(NETWORK) && declared == requested.contains(RECEIVER));
    }

    private static void fixture(String xml) throws Exception {
        check(new ByteArrayInputStream(xml.getBytes(StandardCharsets.UTF_8)), true);
    }

    private static void selfTest() throws Exception {
        String network = "<uses-permission a:name='" + NETWORK + "'/>";
        String declaration = "<permission a:name='" + RECEIVER + "' a:protectionLevel='signature'/>";
        String use = "<uses-permission a:name='" + RECEIVER + "'/>";
        String base = "<manifest xmlns:a='" + ANDROID + "' package='" + APP + "'>" + network +
            "<application a:allowBackup='false' a:fullBackupContent='false' a:usesCleartextTraffic='false'/>" +
            "</manifest>";
        String merged = base.replace(network, network + declaration + use);
        fixture(base);
        fixture(merged);
        fixture(merged.replace("signature", "0x00000002"));
        String[] rejected = {
            base.replace(APP, "other.app"), base.replace(" package='" + APP + "'", ""),
            base.replace(network, ""), base.replace(network, network + network),
            base.replace(network, network + "<uses-permission a:name='android.permission.INTERNET'/>"),
            base.replace(network, network + "<uses-permission-sdk-23 a:name='android.permission.CAMERA'/>"),
            base.replace(network, network + "<uses-permission-sdk-m a:name='android.permission.RECORD_AUDIO'/>"),
            base.replace("uses-permission", "uses-permission-sdk-23"),
            base.replace("a:name", "a:maxSdkVersion='28' a:name"),
            base.replace("a:name", "name"), base.replace(ANDROID, "urn:unrelated"),
            base.replace("allowBackup='false'", "allowBackup='true'"),
            base.replace("a:fullBackupContent='false'", ""), base.replace("a:allowBackup", "allowBackup"),
            base.replace("usesCleartextTraffic='false'", "usesCleartextTraffic='true'"),
            base.replace("<application", "<application a:networkSecurityConfig='@xml/config'"),
            base.replace("<application", "<application a:dataExtractionRules='@xml/rules'"),
            base.replace("<application", "<application a:backupAgent='app.sealed.mobile.Agent'"),
            base.replace("</manifest>", "<application/></manifest>"),
            merged.replace(declaration, ""), merged.replace(use, ""), merged.replace(RECEIVER, "other.app.OWN"),
            merged.replace("signature", "normal"), merged.replace("signature", "0x00000012"),
            "<!DOCTYPE manifest>" + base, base.replace("</manifest>", "")
        };
        for (String xml : rejected) {
            try { fixture(xml); }
            catch (IllegalArgumentException | SAXException expected) { continue; }
            throw new AssertionError("Android manifest negative control was accepted");
        }
        System.out.println("PASS Android manifest fixtures: 3 accepted, " + rejected.length + " rejected");
    }

    public static void main(String[] args) {
        try {
            if (args.length == 2 && args[0].equals("--self-test")) {
                selfTest();
                try (var source = Files.newInputStream(Path.of(args[1]))) { check(source, false); }
                System.out.println("PASS Android source manifest");
            } else {
                require(args.length == 1 && args[0].equals("--apk"));
                check(System.in, true);
            }
        } catch (Exception error) {
            System.err.println("Android manifest could not be verified against the offline preview policy");
            System.exit(1);
        }
    }
}
