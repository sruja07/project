package com.project.cyberpro.importer;

import static com.project.cyberpro.importer.ParserUtil.*;

import java.nio.charset.StandardCharsets;

import org.springframework.stereotype.Component;
import org.w3c.dom.Document;
import org.w3c.dom.Element;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.project.cyberpro.importer.ParsedReport.ParsedHost;
import com.project.cyberpro.importer.ParsedReport.ParsedService;
import com.project.cyberpro.importer.ParsedReport.ParsedVuln;

// OWASP ZAP traditional XML report and JSON report
@Component
public class ZapParser implements ReportParser {

    // Avoid thousands of rows for one noisy alert
    private static final int MAX_INSTANCES = 25;

    private final ObjectMapper mapper = new ObjectMapper();

    @Override public String getId() { return "zap"; }
    @Override public String getName() { return "OWASP ZAP (XML / JSON)"; }
    @Override public String getExtensions() { return ".xml,.json"; }

    @Override
    public boolean canParse(String fileName, String head) {
        return head.contains("OWASPZAPReport")
                || (head.trim().startsWith("{") && head.contains("\"site\"") && head.contains("@version"))
                || (head.trim().startsWith("{") && head.contains("\"alerts\"") && head.contains("riskcode"));
    }

    @Override
    public ParsedReport parse(byte[] content) throws Exception {
        String text = new String(content, StandardCharsets.UTF_8).trim();
        return text.startsWith("{") ? parseJson(text) : parseXmlReport(content);
    }

    private ParsedReport parseXmlReport(byte[] content) throws Exception {
        Document doc = parseXml(content);
        ParsedReport report = new ParsedReport("zap");
        for (Element site : descendants(doc.getDocumentElement(), "site")) {
            ParsedService svc = siteService(report, attr(site, "host"), attr(site, "port"), attr(site, "ssl"));
            String siteName = attr(site, "name");
            for (Element alert : descendants(site, "alertitem")) {
                ParsedVuln template = new ParsedVuln();
                template.title = text(alert, "alert") != null ? text(alert, "alert") : text(alert, "name");
                template.severity = mapRisk(text(alert, "riskcode"));
                template.description = stripHtml(text(alert, "desc"));
                template.resolution = stripHtml(text(alert, "solution"));
                template.refs.addAll(findUrls(text(alert, "reference")));
                String cwe = text(alert, "cweid");
                template.cwe = cwe == null || "-1".equals(cwe) || "0".equals(cwe) ? null : "CWE-" + cwe;
                template.externalId = "zap-" + text(alert, "pluginid");
                template.data = stripHtml(text(alert, "otherinfo"));

                int count = 0;
                for (Element inst : descendants(alert, "instance")) {
                    if (count++ >= MAX_INSTANCES) break;
                    svc.vulns.add(instance(template, siteName, text(inst, "uri"), text(inst, "method"),
                            text(inst, "param"), text(inst, "attack"), text(inst, "evidence")));
                }
                if (count == 0) {
                    svc.vulns.add(instance(template, siteName, siteName, "GET", null, null, null));
                }
            }
        }
        return report;
    }

    private ParsedReport parseJson(String text) throws Exception {
        JsonNode root = mapper.readTree(text);
        ParsedReport report = new ParsedReport("zap");
        for (JsonNode site : root.path("site")) {
            ParsedService svc = siteService(report, site.path("@host").asText(null),
                    site.path("@port").asText(null), site.path("@ssl").asText(null));
            String siteName = site.path("@name").asText(null);
            for (JsonNode alert : site.path("alerts")) {
                ParsedVuln template = new ParsedVuln();
                template.title = alert.hasNonNull("alert") ? alert.get("alert").asText() : alert.path("name").asText();
                template.severity = mapRisk(alert.path("riskcode").asText());
                template.description = stripHtml(alert.path("desc").asText(null));
                template.resolution = stripHtml(alert.path("solution").asText(null));
                template.refs.addAll(findUrls(alert.path("reference").asText(null)));
                String cwe = alert.path("cweid").asText(null);
                template.cwe = cwe == null || "-1".equals(cwe) || "0".equals(cwe) ? null : "CWE-" + cwe;
                template.externalId = "zap-" + alert.path("pluginid").asText();
                template.data = stripHtml(alert.path("otherinfo").asText(null));

                int count = 0;
                for (JsonNode inst : alert.path("instances")) {
                    if (count++ >= MAX_INSTANCES) break;
                    svc.vulns.add(instance(template, siteName, inst.path("uri").asText(null),
                            inst.path("method").asText(null), inst.path("param").asText(null),
                            inst.path("attack").asText(null), inst.path("evidence").asText(null)));
                }
                if (count == 0) {
                    svc.vulns.add(instance(template, siteName, siteName, "GET", null, null, null));
                }
            }
        }
        return report;
    }

    private ParsedService siteService(ParsedReport report, String hostName, String port, String ssl) {
        ParsedHost host = report.host(hostName == null ? "unknown-host" : hostName);
        host.hostname = hostName;
        int p = toInt(port) == null ? ("true".equals(ssl) ? 443 : 80) : toInt(port);
        ParsedService svc = host.service(p, "tcp");
        svc.name = "true".equals(ssl) ? "https" : "http";
        return svc;
    }

    private ParsedVuln instance(ParsedVuln t, String website, String uri, String method,
                                String param, String attack, String evidence) {
        ParsedVuln v = new ParsedVuln();
        v.title = t.title;
        v.severity = t.severity;
        v.description = t.description;
        v.resolution = t.resolution;
        v.refs.addAll(t.refs);
        v.cwe = t.cwe;
        v.externalId = t.externalId;
        v.web = true;
        v.website = website;
        UrlParts parts = parseUrl(uri);
        v.path = parts == null ? uri : parts.path + (parts.query == null ? "" : "?" + parts.query);
        v.method = method;
        v.params = blankToNull(param);
        StringBuilder data = new StringBuilder();
        if (t.data != null) data.append(t.data).append("\n");
        if (blankToNull(attack) != null) data.append("Attack: ").append(attack).append("\n");
        if (blankToNull(evidence) != null) data.append("Evidence: ").append(evidence);
        v.data = blankToNull(data.toString().trim());
        return v;
    }

    // ZAP riskcode: 0=info 1=low 2=medium 3=high
    private String mapRisk(String code) {
        if ("3".equals(code)) return "High";
        if ("2".equals(code)) return "Medium";
        if ("1".equals(code)) return "Low";
        return "Informational";
    }

    private static String blankToNull(String s) {
        return s == null || s.isBlank() ? null : s;
    }
}
