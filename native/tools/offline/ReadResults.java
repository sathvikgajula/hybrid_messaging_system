// Trusted host reads only CTest's JUnit report. No stylesheet, network, schema or DTD.
import java.io.File;
import java.util.*;
import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilderFactory;
import org.w3c.dom.*;

class ReadResults {
    static void require(boolean ok) {
        if (!ok) throw new IllegalArgumentException("incomplete CTest report");
    }
    public static void main(String[] args) throws Exception {
        var parser = DocumentBuilderFactory.newInstance();
        parser.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
        parser.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        parser.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "");
        parser.setAttribute(XMLConstants.ACCESS_EXTERNAL_SCHEMA, "");
        parser.setXIncludeAware(false);
        parser.setExpandEntityReferences(false);
        Element suite = parser.newDocumentBuilder().parse(new File(args[0])).getDocumentElement();
        require("testsuite".equals(suite.getTagName()));
        for (String name : List.of("failures", "disabled", "skipped"))
            require("0".equals(suite.getAttribute(name)));
        require(!suite.hasAttribute("errors") || "0".equals(suite.getAttribute("errors")));
        for (String tag : List.of("error", "failure", "skipped", "testsuite"))
            require(suite.getElementsByTagName(tag).getLength() == 0);
        var names = new TreeSet<String>();
        NodeList tests = suite.getElementsByTagName("testcase");
        require(tests.getLength() > 0 && Integer.toString(tests.getLength()).equals(suite.getAttribute("tests")));
        for (int i=0; i<tests.getLength(); i++) {
            Element test = (Element)tests.item(i);
            String id = test.getAttribute("name");
            require(test.getParentNode() == suite && "run".equals(test.getAttribute("status")));
            require(id.matches("[A-Za-z0-9_.-]+") && names.add(id));
            double seconds = Double.parseDouble(test.getAttribute("time"));
            require(seconds >= 0 && Double.isFinite(seconds));
        }
        names.forEach(System.out::println);
    }
}
