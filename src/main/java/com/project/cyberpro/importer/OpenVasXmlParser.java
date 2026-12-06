package com.project.cyberpro.importer;

import static com.project.cyberpro.importer.ParserUtil.*;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import org.springframework.stereotype.Component;
import org.w3c.dom.Document;
import org.w3c.dom.Element;

import com.project.cyberpro.InventoryService;
import com.project.cyberpro.importer.ParsedReport.ParsedHost;
import com.project.cyberpro.importer.ParsedReport.ParsedVuln;

// Greenbone / OpenVAS XML report (GMP "report" format)
@Component
public class OpenVasXmlParser implements ReportParser {

    @Override public String getId() { return "openvas"; }
    @Override public String getName() { return "OpenVAS / Greenbone XML"; }
    @Override public String getExtensions() { return ".xml"; }

    @Override
    public boolean canParse(String fileName, String head) {
        String h = head.toLowerCase();
        return h.contains("<report") && (h.contains("openvas") || h.contains("greenbone")
                || h.contains("<nvt") || h.contains("format_id") || h.contains("<results"));
    }

    @Override
    public ParsedReport parse(byte[] content) throws Exception {
        Document doc = parseXml(content);
        ParsedReport report = new ParsedReport("openvas");

        for (Element result : descendants(doc.getDocumentElement(), "result")) {
            Element hostEl = child(result, "host");
            if (hostEl == null) continue;  // <result> elements inside <results> summaries only
            String ip = hostEl.getFirstChild() == null ? null : hostEl.getFirstChild().getTextContent().trim();
            if (ip == null || ip.isBlank()) continue;

            ParsedHost host = report.host(ip);
            String hostname = text(hostEl, "hostname");
            if (hostname != null) host.hostname = hostname;

            Element nvt = child(result, "nvt");
            Map<String, String> tags = parseTags(text(nvt, "tags"));

            ParsedVuln v = new ParsedVuln();
            v.title = text(result, "name") != null ? text(result, "name") : text(nvt, "name");
            v.externalId = attr(nvt, "oid");
            Double score = toDouble(text(result, "severity"));
            if (score == null) score = toDouble(text(nvt, "cvss_base"));
            v.cvssScore = score;
            v.cvssVector = tags.get("cvss_base_vector");
            String threat = text(result, "threat");
            if (score != null && score >= 9.0) {
                v.severity = "Critical";
            } else if (threat != null && !"Log".equalsIgnoreCase(threat) && !"Debug".equalsIgnoreCase(threat)) {
                v.severity = InventoryService.normalizeSeverity(threat);
            } else {
                v.severity = "Informational";
            }

            List<String> parts = new ArrayList<>();
            if (tags.get("summary") != null) parts.add(tags.get("summary"));
            if (tags.get("insight") != null) parts.add("Insight: " + tags.get("insight"));
            if (tags.get("impact") != null) parts.add("Impact: " + tags.get("impact"));
            if (tags.get("affected") != null) parts.add("Affected: " + tags.get("affected"));
            v.description = parts.isEmpty() ? text(result, "description") : String.join("\n\n", parts);
            v.data = limit(text(result, "description"), 3900);
            v.resolution = text(nvt, "solution") != null ? text(nvt, "solution") : tags.get("solution");

            List<String> cves = new ArrayList<>();
            for (Element ref : descendants(child(nvt, "refs"), "ref")) {
                String type = attr(ref, "type");
                String id = attr(ref, "id");
                if ("cve".equalsIgnoreCase(type)) cves.add(id);
                else if ("url".equalsIgnoreCase(type)) v.refs.add(id);
                else if ("cwe".equalsIgnoreCase(type) && v.cwe == null) v.cwe = id;
            }
            if (cves.isEmpty()) cves = findCves(text(nvt, "cve"));
            if (!cves.isEmpty()) v.cve = String.join(",", cves);

            // "443/tcp" -> service, "general/tcp" -> host-level finding
            String port = text(result, "port");
            Integer portNum = null;
            String proto = "tcp";
            if (port != null && port.contains("/")) {
                portNum = toInt(port.substring(0, port.indexOf('/')));
                proto = port.substring(port.indexOf('/') + 1);
            }
            if (portNum != null && portNum > 0) {
                host.service(portNum, proto).vulns.add(v);
            } else {
                host.vulns.add(v);
            }
        }
        return report;
    }

    // NVT tags look like "cvss_base_vector=AV:N/...|summary=...|solution=..."
    private Map<String, String> parseTags(String tags) {
        Map<String, String> map = new HashMap<>();
        if (tags == null) return map;
        for (String pair : tags.split("\\|")) {
            int eq = pair.indexOf('=');
            if (eq > 0) map.put(pair.substring(0, eq).trim(), pair.substring(eq + 1).trim());
        }
        return map;
    }
}
