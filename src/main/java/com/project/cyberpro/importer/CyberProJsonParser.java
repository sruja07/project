package com.project.cyberpro.importer;

import java.util.HashMap;
import java.util.Map;

import org.springframework.stereotype.Component;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.project.cyberpro.importer.ParsedReport.ParsedHost;
import com.project.cyberpro.importer.ParsedReport.ParsedVuln;

// Re-imports a workspace exported from CyberPro (Reports -> Export JSON). Useful for backups.
@Component
public class CyberProJsonParser implements ReportParser {

    private final ObjectMapper mapper = new ObjectMapper();

    @Override public String getId() { return "cyberpro"; }
    @Override public String getName() { return "CyberPro workspace JSON"; }
    @Override public String getExtensions() { return ".json"; }

    @Override
    public boolean canParse(String fileName, String head) {
        return head.contains("\"cyberpro-workspace\"");
    }

    @Override
    public ParsedReport parse(byte[] content) throws Exception {
        JsonNode root = mapper.readTree(content);
        ParsedReport report = new ParsedReport("cyberpro");
        Map<String, ParsedHost> hostsByIp = new HashMap<>();

        for (JsonNode h : root.path("hosts")) {
            ParsedHost host = report.host(h.path("ip").asText());
            host.hostname = h.path("hostname").asText(null);
            host.os = h.path("os").asText(null);
            host.mac = h.path("mac").asText(null);
            for (JsonNode s : h.path("services")) {
                var svc = host.service(s.path("port").asInt(), s.path("protocol").asText("tcp"));
                svc.name = s.path("name").asText(null);
                svc.status = s.path("status").asText("open");
                svc.version = s.path("version").asText(null);
            }
            hostsByIp.put(host.ip, host);
        }

        for (JsonNode j : root.path("vulnerabilities")) {
            ParsedVuln v = new ParsedVuln();
            v.title = j.path("title").asText();
            v.severity = j.path("severity").asText(null);
            v.status = j.path("status").asText(null);
            v.description = j.path("description").asText(null);
            v.resolution = j.path("resolution").asText(null);
            v.cve = j.path("cve").asText(null);
            v.cwe = j.path("cwe").asText(null);
            v.cvssScore = j.hasNonNull("cvssScore") ? j.get("cvssScore").asDouble() : null;
            v.cvssVector = j.path("cvssVector").asText(null);
            j.path("refs").forEach(r -> v.refs.add(r.asText()));
            v.tags = j.path("tags").asText(null);
            v.confirmed = j.hasNonNull("confirmed") ? j.get("confirmed").asBoolean() : null;
            v.data = j.path("data").asText(null);
            v.externalId = j.path("externalId").asText(null);
            v.web = "VulnerabilityWeb".equals(j.path("type").asText());
            v.website = j.path("website").asText(null);
            v.path = j.path("path").asText(null);
            v.method = j.path("method").asText(null);
            v.params = j.path("params").asText(null);
            v.statusCode = j.hasNonNull("statusCode") ? j.get("statusCode").asInt() : null;
            v.request = j.path("request").asText(null);
            v.response = j.path("response").asText(null);

            String ip = j.path("host").asText(null);
            if (ip == null) {
                v.asset = j.path("affectedAsset").asText(null);
                report.orphanVulns.add(v);
                continue;
            }
            ParsedHost host = hostsByIp.computeIfAbsent(ip, report::host);
            if (j.hasNonNull("port")) {
                host.service(j.get("port").asInt(), j.path("protocol").asText("tcp")).vulns.add(v);
            } else {
                host.vulns.add(v);
            }
        }
        return report;
    }
}
