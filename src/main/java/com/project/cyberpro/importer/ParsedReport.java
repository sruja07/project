package com.project.cyberpro.importer;

import java.util.ArrayList;
import java.util.List;

/**
 * Tool-neutral result of parsing a scanner report.
 * Every parser fills this model; ImportService turns it into hosts, services and findings.
 */
public class ParsedReport {

    public String tool;

    public final List<ParsedHost> hosts = new ArrayList<>();

    // Findings that are not attached to a host (free-text asset only)
    public final List<ParsedVuln> orphanVulns = new ArrayList<>();

    public ParsedReport(String tool) {
        this.tool = tool;
    }

    // Returns the existing host with this address or adds a new one
    public ParsedHost host(String ip) {
        for (ParsedHost h : hosts) {
            if (h.ip.equalsIgnoreCase(ip)) {
                return h;
            }
        }
        ParsedHost h = new ParsedHost(ip);
        hosts.add(h);
        return h;
    }

    public int vulnCount() {
        int count = orphanVulns.size();
        for (ParsedHost h : hosts) {
            count += h.vulns.size();
            for (ParsedService s : h.services) {
                count += s.vulns.size();
            }
        }
        return count;
    }

    public static class ParsedHost {
        public String ip;
        public String hostname;
        public String os;
        public String mac;
        public final List<ParsedService> services = new ArrayList<>();
        public final List<ParsedVuln> vulns = new ArrayList<>();

        public ParsedHost(String ip) {
            this.ip = ip;
        }

        public ParsedService service(int port, String protocol) {
            String proto = protocol == null || protocol.isBlank() ? "tcp" : protocol.toLowerCase();
            for (ParsedService s : services) {
                if (s.port == port && s.protocol.equals(proto)) {
                    return s;
                }
            }
            ParsedService s = new ParsedService(port, proto);
            services.add(s);
            return s;
        }
    }

    public static class ParsedService {
        public int port;
        public String protocol;
        public String name;
        public String status = "open";
        public String version;
        public final List<ParsedVuln> vulns = new ArrayList<>();

        public ParsedService(int port, String protocol) {
            this.port = port;
            this.protocol = protocol;
        }
    }

    public static class ParsedVuln {
        public String title;
        public String description;
        public String severity;
        public String status;
        public String resolution;
        public String cve;
        public String cwe;
        public Double cvssScore;
        public String cvssVector;
        public final List<String> refs = new ArrayList<>();
        public String data;
        public String externalId;
        public String tags;
        public Boolean confirmed;
        // Free-text asset for orphan findings
        public String asset;
        // Web finding fields
        public boolean web;
        public String website;
        public String path;
        public String method;
        public String params;
        public String request;
        public String response;
        public Integer statusCode;
    }
}
