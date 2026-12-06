package com.project.cyberpro.importer;

import java.io.ByteArrayInputStream;
import java.net.URI;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;

import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.Node;
import org.w3c.dom.NodeList;

/**
 * Shared helpers for parsers: XXE-safe XML loading, DOM shortcuts, HTML stripping, URL parsing.
 */
public final class ParserUtil {

    private static final Pattern CVE_PATTERN = Pattern.compile("CVE-\\d{4}-\\d{4,7}", Pattern.CASE_INSENSITIVE);
    private static final Pattern CWE_PATTERN = Pattern.compile("CWE-?(\\d+)", Pattern.CASE_INSENSITIVE);

    private ParserUtil() {
    }

    /**
     * Parse untrusted XML safely: DOCTYPEs are tolerated (Nmap and Burp include one)
     * but external entities and external DTDs are never loaded (prevents XXE).
     */
    public static Document parseXml(byte[] content) throws Exception {
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        factory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
        factory.setFeature("http://xml.org/sax/features/external-general-entities", false);
        factory.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
        factory.setFeature("http://apache.org/xml/features/nonvalidating/load-external-dtd", false);
        factory.setXIncludeAware(false);
        factory.setExpandEntityReferences(false);
        factory.setNamespaceAware(false);
        DocumentBuilder builder = factory.newDocumentBuilder();
        builder.setErrorHandler(null);
        return builder.parse(new ByteArrayInputStream(content));
    }

    // Direct child elements with the given tag name
    public static List<Element> children(Element parent, String tag) {
        List<Element> list = new ArrayList<>();
        if (parent == null) return list;
        NodeList nodes = parent.getChildNodes();
        for (int i = 0; i < nodes.getLength(); i++) {
            Node n = nodes.item(i);
            if (n instanceof Element e && e.getTagName().equals(tag)) {
                list.add(e);
            }
        }
        return list;
    }

    // All descendant elements with the given tag name
    public static List<Element> descendants(Element parent, String tag) {
        List<Element> list = new ArrayList<>();
        if (parent == null) return list;
        NodeList nodes = parent.getElementsByTagName(tag);
        for (int i = 0; i < nodes.getLength(); i++) {
            list.add((Element) nodes.item(i));
        }
        return list;
    }

    public static Element child(Element parent, String tag) {
        List<Element> list = children(parent, tag);
        return list.isEmpty() ? null : list.get(0);
    }

    // Trimmed text of the first direct child with this tag (null when missing/empty)
    public static String text(Element parent, String tag) {
        Element e = child(parent, tag);
        if (e == null) return null;
        String t = e.getTextContent();
        return t == null || t.isBlank() ? null : t.trim();
    }

    public static String attr(Element e, String name) {
        if (e == null || !e.hasAttribute(name)) return null;
        String v = e.getAttribute(name);
        return v.isBlank() ? null : v.trim();
    }

    // Remove HTML tags/entities that scanners embed in descriptions
    public static String stripHtml(String html) {
        if (html == null) return null;
        String text = html
                .replaceAll("(?i)<br\\s*/?>", "\n")
                .replaceAll("(?i)</p>|</li>|</div>", "\n")
                .replaceAll("(?i)<li>", "- ")
                .replaceAll("<[^>]+>", "")
                .replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"")
                .replace("&#39;", "'").replace("&nbsp;", " ").replace("&amp;", "&")
                .replaceAll("[ \\t]+", " ")
                .replaceAll("\\n\\s*\\n+", "\n")
                .trim();
        return text.isEmpty() ? null : text;
    }

    public static List<String> findCves(String text) {
        Set<String> set = new LinkedHashSet<>();
        if (text != null) {
            Matcher m = CVE_PATTERN.matcher(text);
            while (m.find()) set.add(m.group().toUpperCase());
        }
        return new ArrayList<>(set);
    }

    public static String findCwe(String text) {
        if (text == null) return null;
        Matcher m = CWE_PATTERN.matcher(text);
        return m.find() ? "CWE-" + m.group(1) : null;
    }

    // Extract http(s) links from free text / HTML
    public static List<String> findUrls(String text) {
        Set<String> set = new LinkedHashSet<>();
        if (text != null) {
            Matcher m = Pattern.compile("https?://[^\\s\"'<>]+").matcher(text);
            while (m.find()) set.add(m.group());
        }
        return new ArrayList<>(set);
    }

    public static Integer toInt(String s) {
        if (s == null) return null;
        try {
            return Integer.parseInt(s.trim());
        } catch (NumberFormatException e) {
            return null;
        }
    }

    public static Double toDouble(String s) {
        if (s == null) return null;
        try {
            return Double.parseDouble(s.trim());
        } catch (NumberFormatException e) {
            return null;
        }
    }

    public static String limit(String s, int max) {
        if (s == null) return null;
        return s.length() > max ? s.substring(0, max) + "\n...[truncated]" : s;
    }

    /** Parsed pieces of a URL: host, port, path, scheme. */
    public static class UrlParts {
        public String scheme;
        public String host;
        public int port;
        public String path;
        public String query;
    }

    public static UrlParts parseUrl(String url) {
        if (url == null || url.isBlank()) return null;
        try {
            String u = url.trim();
            if (!u.contains("://")) u = "http://" + u;
            URI uri = URI.create(u.replace(" ", "%20"));
            if (uri.getHost() == null) return null;
            UrlParts p = new UrlParts();
            p.scheme = uri.getScheme() == null ? "http" : uri.getScheme().toLowerCase();
            p.host = uri.getHost();
            p.port = uri.getPort() != -1 ? uri.getPort() : ("https".equals(p.scheme) ? 443 : 80);
            p.path = uri.getRawPath() == null || uri.getRawPath().isEmpty() ? "/" : uri.getRawPath();
            p.query = uri.getRawQuery();
            return p;
        } catch (Exception e) {
            return null;
        }
    }
}
