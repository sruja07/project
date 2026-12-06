package com.project.cyberpro.importer;

import static com.project.cyberpro.importer.ParserUtil.*;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import org.springframework.stereotype.Component;

import com.project.cyberpro.importer.ParsedReport.ParsedHost;
import com.project.cyberpro.importer.ParsedReport.ParsedService;
import com.project.cyberpro.importer.ParsedReport.ParsedVuln;

/**
 * Generic CSV importer (Faraday "CSV" plugin). Columns are matched by header name,
 * so it accepts CyberPro's own CSV export and most spreadsheet / scanner CSVs.
 */
@Component
public class CsvReportParser implements ReportParser {

    // Normalised header -> field name
    private static final Map<String, String> ALIASES = new HashMap<>();

    static {
        alias("title", "title", "name", "vulnerability", "vulnname", "vulnerabilityname", "issue", "finding", "pluginname");
        alias("severity", "severity", "risk", "riskfactor", "sev", "threat");
        alias("description", "description", "desc", "details", "synopsis");
        alias("asset", "affectedasset", "asset", "target", "url", "location", "affected");
        alias("ip", "ip", "host", "hostip", "address", "ipaddress");
        alias("hostname", "hostname", "fqdn", "dnsname");
        alias("os", "os", "operatingsystem");
        alias("port", "port");
        alias("protocol", "protocol", "proto");
        alias("service", "service", "servicename", "svc");
        alias("status", "status", "state");
        alias("cve", "cve", "cves", "cveid");
        alias("cwe", "cwe", "cweid");
        alias("cvss", "cvss", "cvssscore", "cvssbasescore", "cvss3basescore", "cvssv3", "score");
        alias("cvssvector", "cvssvector");
        alias("resolution", "resolution", "solution", "remediation", "fix");
        alias("refs", "references", "refs", "reference", "seealso");
        alias("tags", "tags");
        alias("confirmed", "confirmed");
        alias("data", "evidence", "data", "pluginoutput", "output", "proof");
        alias("website", "website");
        alias("path", "path", "uri");
        alias("method", "method");
        alias("type", "type", "vulntype");
        alias("externalid", "externalid", "pluginid");
    }

    private static void alias(String field, String... headers) {
        for (String h : headers) ALIASES.put(h, field);
    }

    @Override public String getId() { return "csv"; }
    @Override public String getName() { return "Generic CSV"; }
    @Override public String getExtensions() { return ".csv"; }

    @Override
    public boolean canParse(String fileName, String head) {
        if (fileName.endsWith(".csv")) return true;
        String first = head.split("\\r?\\n", 2)[0].toLowerCase();
        return first.contains(",") && (first.contains("title") || first.contains("name"))
                && (first.contains("severity") || first.contains("risk"));
    }

    @Override
    public ParsedReport parse(byte[] content) throws Exception {
        String text = new String(content, StandardCharsets.UTF_8);
        if (text.startsWith("\uFEFF")) text = text.substring(1);
        List<List<String>> rows = readCsv(text);
        ParsedReport report = new ParsedReport("csv");
        if (rows.isEmpty()) return report;

        // Map column index -> field
        List<String> header = rows.get(0);
        String[] fields = new String[header.size()];
        boolean hasTitle = false;
        for (int i = 0; i < header.size(); i++) {
            String key = header.get(i).toLowerCase().replaceAll("[^a-z0-9]", "");
            fields[i] = ALIASES.get(key);
            if ("title".equals(fields[i])) hasTitle = true;
        }
        if (!hasTitle) {
            throw new IllegalArgumentException("CSV must contain a 'Title' or 'Name' column.");
        }

        for (int r = 1; r < rows.size(); r++) {
            List<String> row = rows.get(r);
            Map<String, String> rec = new HashMap<>();
            for (int i = 0; i < row.size() && i < fields.length; i++) {
                if (fields[i] != null && !row.get(i).isBlank() && !rec.containsKey(fields[i])) {
                    String value = row.get(i).trim();
                    // Undo the formula-injection guard added by CyberPro's CSV export ('=..., '+..., '-..., '@...)
                    if (value.length() > 1 && value.charAt(0) == '\'' && "=+-@".indexOf(value.charAt(1)) >= 0) {
                        value = value.substring(1);
                    }
                    rec.put(fields[i], value);
                }
            }
            if (rec.get("title") == null) continue;
            addRow(report, rec);
        }
        return report;
    }

    private void addRow(ParsedReport report, Map<String, String> rec) {
        ParsedVuln v = new ParsedVuln();
        v.title = rec.get("title");
        v.severity = rec.get("severity");
        v.status = rec.get("status");
        v.description = rec.get("description");
        v.resolution = rec.get("resolution");
        v.cve = rec.get("cve");
        v.cwe = rec.get("cwe");
        v.cvssScore = toDouble(rec.get("cvss"));
        v.cvssVector = rec.get("cvssvector");
        v.tags = rec.get("tags");
        v.data = rec.get("data");
        v.externalId = rec.get("externalid");
        v.confirmed = rec.get("confirmed") == null ? null
                : rec.get("confirmed").toLowerCase().matches("true|yes|1|y");
        if (rec.get("refs") != null) {
            for (String ref : rec.get("refs").split("[\\s;|]+")) {
                if (!ref.isBlank()) v.refs.add(ref);
            }
        }

        String ip = rec.get("ip");
        Integer port = toInt(rec.get("port"));
        String path = rec.get("path");
        String asset = rec.get("asset");

        // Derive host / port / path from a free-text asset such as "10.0.0.5:8080/login" or a URL
        if (ip == null && asset != null) {
            if (asset.contains("://")) {
                UrlParts u = parseUrl(asset);
                if (u != null) {
                    ip = u.host;
                    if (port == null) port = u.port;
                    if (path == null && !"/".equals(u.path)) path = u.path;
                    if (v.website == null) v.website = u.scheme + "://" + u.host;
                }
            } else if (asset.matches("^[A-Za-z0-9._\\-]+(:\\d{1,5})?(/\\S*)?$")) {
                String hostPart = asset;
                int slash = hostPart.indexOf('/');
                if (slash > 0) {
                    if (path == null) path = hostPart.substring(slash);
                    hostPart = hostPart.substring(0, slash);
                }
                int colon = hostPart.indexOf(':');
                if (colon > 0) {
                    if (port == null) port = toInt(hostPart.substring(colon + 1));
                    hostPart = hostPart.substring(0, colon);
                }
                ip = hostPart;
            }
        }

        if (rec.get("website") != null) v.website = rec.get("website");
        String type = rec.get("type") == null ? "" : rec.get("type").toLowerCase();
        if (path != null || v.website != null || type.startsWith("web") || type.equals("vulnerabilityweb")) {
            v.web = true;
            v.path = path;
            v.method = rec.get("method");
        }

        if (ip == null) {
            v.asset = asset;
            report.orphanVulns.add(v);
            return;
        }

        ParsedHost host = report.host(ip);
        if (rec.get("hostname") != null) host.hostname = rec.get("hostname");
        if (rec.get("os") != null) host.os = rec.get("os");
        if (port != null && port > 0) {
            ParsedService svc = host.service(port, rec.get("protocol"));
            if (rec.get("service") != null) svc.name = rec.get("service");
            svc.vulns.add(v);
        } else {
            host.vulns.add(v);
        }
    }

    // RFC 4180 reader: handles quotes, escaped quotes and newlines inside quoted fields
    public static List<List<String>> readCsv(String text) {
        List<List<String>> rows = new ArrayList<>();
        List<String> row = new ArrayList<>();
        StringBuilder field = new StringBuilder();
        boolean quoted = false;
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (quoted) {
                if (c == '"') {
                    if (i + 1 < text.length() && text.charAt(i + 1) == '"') {
                        field.append('"');
                        i++;
                    } else {
                        quoted = false;
                    }
                } else {
                    field.append(c);
                }
            } else if (c == '"') {
                quoted = true;
            } else if (c == ',') {
                row.add(field.toString());
                field.setLength(0);
            } else if (c == '\n' || c == '\r') {
                if (c == '\r' && i + 1 < text.length() && text.charAt(i + 1) == '\n') i++;
                row.add(field.toString());
                field.setLength(0);
                if (!(row.size() == 1 && row.get(0).isEmpty())) rows.add(row);
                row = new ArrayList<>();
            } else {
                field.append(c);
            }
        }
        if (field.length() > 0 || !row.isEmpty()) {
            row.add(field.toString());
            rows.add(row);
        }
        return rows;
    }
}
