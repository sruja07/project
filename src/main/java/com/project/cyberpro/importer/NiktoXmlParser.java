package com.project.cyberpro.importer;

import static com.project.cyberpro.importer.ParserUtil.*;

import org.springframework.stereotype.Component;
import org.w3c.dom.Document;
import org.w3c.dom.Element;

import com.project.cyberpro.importer.ParsedReport.ParsedHost;
import com.project.cyberpro.importer.ParsedReport.ParsedService;
import com.project.cyberpro.importer.ParsedReport.ParsedVuln;

// Nikto web server scanner XML output (-Format xml)
@Component
public class NiktoXmlParser implements ReportParser {

    @Override public String getId() { return "nikto"; }
    @Override public String getName() { return "Nikto XML"; }
    @Override public String getExtensions() { return ".xml"; }

    @Override
    public boolean canParse(String fileName, String head) {
        return head.contains("<niktoscan") || head.contains("niktoscan.dtd");
    }

    @Override
    public ParsedReport parse(byte[] content) throws Exception {
        Document doc = parseXml(content);
        ParsedReport report = new ParsedReport("nikto");

        for (Element details : descendants(doc.getDocumentElement(), "scandetails")) {
            String ip = attr(details, "targetip");
            String hostname = attr(details, "targethostname");
            Integer port = toInt(attr(details, "targetport"));
            if (ip == null) ip = hostname;
            if (ip == null) continue;

            ParsedHost host = report.host(ip);
            host.hostname = hostname;
            ParsedService svc = host.service(port == null ? 80 : port, "tcp");
            String banner = attr(details, "targetbanner");
            if (banner != null) svc.version = banner;
            boolean ssl = descendants(details, "ssl").size() > 0 || (port != null && port == 443);
            svc.name = ssl ? "https" : "http";
            String sitename = attr(details, "sitename");

            for (Element item : children(details, "item")) {
                String desc = text(item, "description");
                ParsedVuln v = new ParsedVuln();
                v.web = true;
                v.title = summarize(desc);
                v.description = desc;
                v.severity = classify(desc);
                v.externalId = "nikto-" + attr(item, "id");
                v.method = attr(item, "method");
                v.path = text(item, "uri");
                v.website = sitename;
                String refs = text(item, "references");
                if (refs != null) v.refs.addAll(findUrls(refs));
                String nameLink = text(item, "namelink");
                if (nameLink != null) v.data = "URL: " + nameLink;
                svc.vulns.add(v);
            }
        }
        return report;
    }

    // Nikto has no severity; use keywords to triage
    private String classify(String desc) {
        String d = desc == null ? "" : desc.toLowerCase();
        if (d.contains("sql injection") || d.contains("remote code") || d.contains("command execution")
                || d.contains("backdoor")) return "High";
        if (d.contains("xss") || d.contains("cross-site") || d.contains("traversal")
                || d.contains("vulnerable") || d.contains("default credentials")) return "Medium";
        if (d.contains("header") || d.contains("cookie") || d.contains("directory indexing")
                || d.contains("outdated") || d.contains("disclos")) return "Low";
        return "Informational";
    }

    // First sentence of the Nikto message makes a readable title
    private String summarize(String desc) {
        if (desc == null || desc.isBlank()) return "Nikto finding";
        String s = desc.replaceAll("^/[^:]*:\\s*", "").trim();
        int dot = s.indexOf(". ");
        if (dot > 20) s = s.substring(0, dot);
        return s.length() > 200 ? s.substring(0, 197) + "..." : s;
    }
}
