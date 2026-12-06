package com.project.cyberpro.importer;

import static com.project.cyberpro.importer.ParserUtil.*;

import java.util.ArrayList;
import java.util.List;

import org.springframework.stereotype.Component;
import org.w3c.dom.Document;
import org.w3c.dom.Element;

import com.project.cyberpro.InventoryService;
import com.project.cyberpro.importer.ParsedReport.ParsedHost;
import com.project.cyberpro.importer.ParsedReport.ParsedVuln;

// Tenable Nessus .nessus (NessusClientData_v2) export
@Component
public class NessusXmlParser implements ReportParser {

    @Override public String getId() { return "nessus"; }
    @Override public String getName() { return "Nessus (.nessus)"; }
    @Override public String getExtensions() { return ".nessus,.xml"; }

    @Override
    public boolean canParse(String fileName, String head) {
        return head.contains("NessusClientData_v2") || fileName.endsWith(".nessus");
    }

    @Override
    public ParsedReport parse(byte[] content) throws Exception {
        Document doc = parseXml(content);
        ParsedReport report = new ParsedReport("nessus");

        for (Element rh : descendants(doc.getDocumentElement(), "ReportHost")) {
            String ip = attr(rh, "name");
            String fqdn = null, os = null, mac = null;
            for (Element tag : descendants(child(rh, "HostProperties"), "tag")) {
                String name = attr(tag, "name");
                String value = tag.getTextContent() == null ? null : tag.getTextContent().trim();
                if ("host-ip".equals(name)) ip = value;
                else if ("host-fqdn".equals(name) || "hostname".equals(name)) fqdn = value;
                else if ("operating-system".equals(name)) os = value;
                else if ("mac-address".equals(name)) mac = value;
            }
            if (ip == null) continue;

            ParsedHost host = report.host(ip);
            host.hostname = fqdn;
            host.os = os == null ? null : os.split("\n")[0];
            host.mac = mac == null ? null : mac.split("\n")[0];

            for (Element item : children(rh, "ReportItem")) {
                ParsedVuln v = new ParsedVuln();
                v.title = attr(item, "pluginName");
                v.externalId = "nessus-" + attr(item, "pluginID");
                String risk = text(item, "risk_factor");
                v.severity = mapSeverity(attr(item, "severity"), risk);

                String synopsis = text(item, "synopsis");
                String description = text(item, "description");
                v.description = synopsis != null && description != null
                        ? synopsis + "\n\n" + description
                        : (description != null ? description : synopsis);
                v.resolution = text(item, "solution");
                v.data = limit(text(item, "plugin_output"), 3900);

                Double cvss3 = toDouble(text(item, "cvss3_base_score"));
                v.cvssScore = cvss3 != null ? cvss3 : toDouble(text(item, "cvss_base_score"));
                v.cvssVector = text(item, "cvss3_vector") != null ? text(item, "cvss3_vector") : text(item, "cvss_vector");

                List<String> cves = new ArrayList<>();
                for (Element c : children(item, "cve")) cves.add(c.getTextContent().trim());
                if (!cves.isEmpty()) v.cve = String.join(",", cves);
                List<Element> cwes = children(item, "cwe");
                if (!cwes.isEmpty()) v.cwe = "CWE-" + cwes.get(0).getTextContent().trim();
                String seeAlso = text(item, "see_also");
                if (seeAlso != null) {
                    for (String ref : seeAlso.split("\\s+")) {
                        if (!ref.isBlank()) v.refs.add(ref.trim());
                    }
                }

                Integer port = toInt(attr(item, "port"));
                if (port != null && port > 0) {
                    var svc = host.service(port, attr(item, "protocol"));
                    String svcName = attr(item, "svc_name");
                    if (svcName != null && svc.name == null) svc.name = svcName.replace("?", "");
                    svc.vulns.add(v);
                } else {
                    host.vulns.add(v);
                }
            }
        }
        return report;
    }

    // Nessus severity attribute: 0=info 1=low 2=medium 3=high 4=critical
    private String mapSeverity(String severity, String riskFactor) {
        if (riskFactor != null && !"None".equalsIgnoreCase(riskFactor)) {
            return InventoryService.normalizeSeverity(riskFactor);
        }
        if ("0".equals(severity) || severity == null) return "Informational";
        return InventoryService.normalizeSeverity(severity);
    }
}
