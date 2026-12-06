package com.project.cyberpro.importer;

import static com.project.cyberpro.importer.ParserUtil.*;

import java.util.List;

import org.springframework.stereotype.Component;
import org.w3c.dom.Document;
import org.w3c.dom.Element;

import com.project.cyberpro.importer.ParsedReport.ParsedHost;
import com.project.cyberpro.importer.ParsedReport.ParsedService;
import com.project.cyberpro.importer.ParsedReport.ParsedVuln;

// Nmap -oX output: hosts, open ports, service versions, OS guess and NSE script results
@Component
public class NmapXmlParser implements ReportParser {

    @Override public String getId() { return "nmap"; }
    @Override public String getName() { return "Nmap XML"; }
    @Override public String getExtensions() { return ".xml"; }

    @Override
    public boolean canParse(String fileName, String head) {
        return head.contains("<nmaprun");
    }

    @Override
    public ParsedReport parse(byte[] content) throws Exception {
        Document doc = parseXml(content);
        ParsedReport report = new ParsedReport("nmap");

        for (Element hostEl : descendants(doc.getDocumentElement(), "host")) {
            Element status = child(hostEl, "status");
            if (status != null && !"up".equals(attr(status, "state"))) {
                continue;
            }

            String ip = null;
            String mac = null;
            for (Element addr : children(hostEl, "address")) {
                String type = attr(addr, "addrtype");
                if ("mac".equals(type)) {
                    mac = attr(addr, "addr");
                } else if (ip == null) {
                    ip = attr(addr, "addr");
                }
            }
            if (ip == null) continue;

            ParsedHost host = report.host(ip);
            host.mac = mac;
            for (Element hn : descendants(child(hostEl, "hostnames"), "hostname")) {
                host.hostname = attr(hn, "name");
                break;
            }
            Element os = child(hostEl, "os");
            if (os != null) {
                List<Element> matches = children(os, "osmatch");
                if (!matches.isEmpty()) host.os = attr(matches.get(0), "name");
            }

            for (Element port : descendants(child(hostEl, "ports"), "port")) {
                Element state = child(port, "state");
                String portState = state == null ? "open" : attr(state, "state");
                if (portState == null || !portState.startsWith("open")) {
                    continue;
                }
                Integer portId = toInt(attr(port, "portid"));
                if (portId == null) continue;

                ParsedService svc = host.service(portId, attr(port, "protocol"));
                svc.status = portState.contains("filtered") ? "filtered" : "open";
                Element serviceEl = child(port, "service");
                if (serviceEl != null) {
                    svc.name = attr(serviceEl, "name");
                    String version = join(attr(serviceEl, "product"), attr(serviceEl, "version"),
                            attr(serviceEl, "extrainfo"));
                    svc.version = version.isBlank() ? null : version;
                }
                for (Element script : children(port, "script")) {
                    svc.vulns.add(scriptToVuln(script));
                }
            }

            for (Element script : descendants(child(hostEl, "hostscript"), "script")) {
                host.vulns.add(scriptToVuln(script));
            }
        }
        return report;
    }

    // Every NSE script result becomes a finding; "VULNERABLE" output is escalated
    private ParsedVuln scriptToVuln(Element script) {
        String id = attr(script, "id");
        String output = attr(script, "output");
        ParsedVuln v = new ParsedVuln();
        v.title = "Nmap NSE: " + id;
        v.externalId = id;
        v.data = limit(output, 3900);
        boolean vulnerable = output != null && output.toUpperCase().contains("VULNERABLE")
                && !output.toUpperCase().contains("NOT VULNERABLE");
        v.severity = vulnerable ? "High" : "Informational";
        v.description = "Result of the Nmap scripting engine check '" + id + "'.";
        List<String> cves = findCves(output);
        if (!cves.isEmpty()) v.cve = String.join(",", cves);
        v.refs.addAll(findUrls(output));
        return v;
    }

    private static String join(String... parts) {
        StringBuilder sb = new StringBuilder();
        for (String p : parts) {
            if (p != null && !p.isBlank()) {
                if (sb.length() > 0) sb.append(' ');
                sb.append(p.trim());
            }
        }
        return sb.toString();
    }
}
