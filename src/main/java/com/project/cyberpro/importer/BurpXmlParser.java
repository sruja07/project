package com.project.cyberpro.importer;

import static com.project.cyberpro.importer.ParserUtil.*;

import java.nio.charset.StandardCharsets;
import java.util.Base64;

import org.springframework.stereotype.Component;
import org.w3c.dom.Document;
import org.w3c.dom.Element;

import com.project.cyberpro.InventoryService;
import com.project.cyberpro.importer.ParsedReport.ParsedHost;
import com.project.cyberpro.importer.ParsedReport.ParsedService;
import com.project.cyberpro.importer.ParsedReport.ParsedVuln;

// Burp Suite "Report selected issues" XML export
@Component
public class BurpXmlParser implements ReportParser {

    @Override public String getId() { return "burp"; }
    @Override public String getName() { return "Burp Suite XML"; }
    @Override public String getExtensions() { return ".xml"; }

    @Override
    public boolean canParse(String fileName, String head) {
        return head.contains("<issues") && head.contains("burpVersion");
    }

    @Override
    public ParsedReport parse(byte[] content) throws Exception {
        Document doc = parseXml(content);
        ParsedReport report = new ParsedReport("burp");

        for (Element issue : descendants(doc.getDocumentElement(), "issue")) {
            Element hostEl = child(issue, "host");
            String baseUrl = hostEl == null ? null : hostEl.getTextContent().trim();
            UrlParts url = parseUrl(baseUrl);
            String ip = attr(hostEl, "ip");
            if (ip == null) ip = url != null ? url.host : "unknown-host";

            ParsedHost host = report.host(ip);
            if (url != null) host.hostname = url.host;
            ParsedService svc = host.service(url == null ? 80 : url.port, "tcp");
            svc.name = url == null ? "http" : url.scheme;

            ParsedVuln v = new ParsedVuln();
            v.web = true;
            v.title = text(issue, "name");
            String severity = text(issue, "severity");
            v.severity = "Information".equalsIgnoreCase(severity) ? "Informational"
                    : InventoryService.normalizeSeverity(severity);
            v.externalId = "burp-" + text(issue, "type");
            String background = stripHtml(text(issue, "issueBackground"));
            String detail = stripHtml(text(issue, "issueDetail"));
            v.description = detail != null && background != null ? detail + "\n\n" + background
                    : (detail != null ? detail : background);
            String remediation = stripHtml(text(issue, "remediationDetail"));
            v.resolution = remediation != null ? remediation : stripHtml(text(issue, "remediationBackground"));
            v.refs.addAll(findUrls(text(issue, "references")));
            v.cwe = findCwe(text(issue, "vulnerabilityClassifications"));
            v.website = baseUrl;
            v.path = text(issue, "path");
            v.data = "Location: " + text(issue, "location") + "\nConfidence: " + text(issue, "confidence");

            Element rr = child(issue, "requestresponse");
            if (rr != null) {
                Element req = child(rr, "request");
                Element res = child(rr, "response");
                v.method = attr(req, "method");
                v.request = limit(decode(req), 65000);
                v.response = limit(decode(res), 65000);
            }
            svc.vulns.add(v);
        }
        return report;
    }

    private String decode(Element e) {
        if (e == null) return null;
        String body = e.getTextContent();
        if ("true".equals(attr(e, "base64")) && body != null) {
            try {
                return new String(Base64.getMimeDecoder().decode(body.trim()), StandardCharsets.UTF_8);
            } catch (IllegalArgumentException ex) {
                return body;
            }
        }
        return body;
    }
}
