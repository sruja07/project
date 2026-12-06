package com.project.cyberpro.importer;

import static com.project.cyberpro.importer.ParserUtil.*;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

import org.springframework.stereotype.Component;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.project.cyberpro.InventoryService;
import com.project.cyberpro.importer.ParsedReport.ParsedHost;
import com.project.cyberpro.importer.ParsedReport.ParsedService;
import com.project.cyberpro.importer.ParsedReport.ParsedVuln;

// ProjectDiscovery Nuclei -jsonl / -json-export output
@Component
public class NucleiJsonParser implements ReportParser {

    private final ObjectMapper mapper = new ObjectMapper();

    @Override public String getId() { return "nuclei"; }
    @Override public String getName() { return "Nuclei JSON / JSONL"; }
    @Override public String getExtensions() { return ".json,.jsonl"; }

    @Override
    public boolean canParse(String fileName, String head) {
        return head.contains("\"template-id\"") || head.contains("\"templateID\"");
    }

    @Override
    public ParsedReport parse(byte[] content) throws Exception {
        String text = new String(content, StandardCharsets.UTF_8).trim();
        List<JsonNode> results = new ArrayList<>();
        if (text.startsWith("[")) {
            mapper.readTree(text).forEach(results::add);
        } else {
            for (String line : text.split("\\r?\\n")) {
                if (!line.isBlank()) results.add(mapper.readTree(line));
            }
        }

        ParsedReport report = new ParsedReport("nuclei");
        for (JsonNode r : results) {
            JsonNode info = r.path("info");
            String matched = r.hasNonNull("matched-at") ? r.get("matched-at").asText() : r.path("matched").asText(null);
            String hostField = r.path("host").asText(null);
            UrlParts url = parseUrl(matched != null && matched.contains("://") ? matched : hostField);

            String ip = r.hasNonNull("ip") ? r.get("ip").asText() : (url != null ? url.host : hostField);
            if (ip == null) continue;
            ParsedHost host = report.host(ip);
            if (url != null) host.hostname = url.host;

            Integer port = toInt(r.path("port").asText(null));
            if (port == null && url != null) port = url.port;

            ParsedVuln v = new ParsedVuln();
            v.title = info.path("name").asText(r.path("template-id").asText("Nuclei finding"));
            v.externalId = "nuclei-" + r.path("template-id").asText(r.path("templateID").asText());
            v.severity = InventoryService.normalizeSeverity(info.path("severity").asText("info"));
            v.description = info.path("description").asText(null);
            v.resolution = info.path("remediation").asText(null);
            for (JsonNode ref : info.path("reference")) v.refs.add(ref.asText());
            JsonNode cls = info.path("classification");
            List<String> cves = new ArrayList<>();
            for (JsonNode c : cls.path("cve-id")) cves.add(c.asText().toUpperCase());
            if (!cves.isEmpty()) v.cve = String.join(",", cves);
            for (JsonNode c : cls.path("cwe-id")) {
                v.cwe = c.asText().toUpperCase();
                break;
            }
            if (cls.hasNonNull("cvss-score")) v.cvssScore = cls.get("cvss-score").asDouble();
            v.cvssVector = cls.path("cvss-metrics").asText(null);
            List<String> tags = new ArrayList<>();
            info.path("tags").forEach(t -> tags.add(t.asText()));
            if (info.path("tags").isTextual()) tags.add(info.path("tags").asText());
            v.tags = tags.isEmpty() ? null : String.join(",", tags);

            List<String> extracted = new ArrayList<>();
            r.path("extracted-results").forEach(e -> extracted.add(e.asText()));
            v.data = "Matched at: " + matched + (extracted.isEmpty() ? "" : "\nExtracted: " + String.join(", ", extracted));
            v.request = limit(r.path("request").asText(null), 65000);
            v.response = limit(r.path("response").asText(null), 65000);

            String type = r.path("type").asText("http");
            if ("http".equals(type) && url != null) {
                v.web = true;
                v.website = url.scheme + "://" + url.host + (url.port == 80 || url.port == 443 ? "" : ":" + url.port);
                v.path = url.path + (url.query == null ? "" : "?" + url.query);
                v.method = "GET";
            }

            if (port != null && port > 0) {
                ParsedService svc = host.service(port, "udp".equals(type) ? "udp" : "tcp");
                if (svc.name == null) svc.name = url != null && "http".equals(type) ? url.scheme : type;
                svc.vulns.add(v);
            } else {
                host.vulns.add(v);
            }
        }
        return report;
    }
}
