package com.project.cyberpro;

import java.io.InputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpHeaders;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import javax.net.ssl.SSLException;

import org.springframework.stereotype.Service;

import com.project.cyberpro.importer.ParsedReport;
import com.project.cyberpro.importer.ParsedReport.ParsedHost;
import com.project.cyberpro.importer.ParsedReport.ParsedService;
import com.project.cyberpro.importer.ParsedReport.ParsedVuln;
import com.project.cyberpro.importer.ParserUtil;

/**
 * Built-in lightweight scanner agent (Faraday "Agents" run tools; CyberPro ships two checks):
 *  1. HTTP security headers / cookie / TLS audit of a URL
 *  2. TCP connect scan of common ports with banner grabbing
 * Only scan systems you own or are authorised to test.
 */
@Service
public class LiveScanner {

    private static final int CONNECT_TIMEOUT_MS = 800;

    // Common ports and their usual service names
    private static final Map<Integer, String> COMMON_PORTS = new LinkedHashMap<>();

    static {
        Object[][] ports = {
            {21, "ftp"}, {22, "ssh"}, {23, "telnet"}, {25, "smtp"}, {53, "domain"}, {80, "http"},
            {110, "pop3"}, {111, "rpcbind"}, {135, "msrpc"}, {139, "netbios-ssn"}, {143, "imap"},
            {443, "https"}, {445, "microsoft-ds"}, {465, "smtps"}, {587, "submission"}, {993, "imaps"},
            {995, "pop3s"}, {1433, "ms-sql-s"}, {1521, "oracle"}, {2049, "nfs"}, {2375, "docker"},
            {3000, "http-alt"}, {3306, "mysql"}, {3389, "ms-wbt-server"}, {5432, "postgresql"},
            {5900, "vnc"}, {5985, "winrm"}, {6379, "redis"}, {8000, "http-alt"}, {8080, "http-proxy"},
            {8081, "http-alt"}, {8443, "https-alt"}, {9200, "elasticsearch"}, {11211, "memcached"},
            {27017, "mongodb"}
        };
        for (Object[] p : ports) {
            COMMON_PORTS.put((Integer) p[0], (String) p[1]);
        }
    }

    // ------------------------------------------------------------------ TCP port discovery

    public ParsedReport portScan(String target) throws Exception {
        String hostName = extractHost(target);
        InetAddress address = InetAddress.getByName(hostName);
        String ip = address.getHostAddress();

        ParsedReport report = new ParsedReport("cyberpro-portscan");
        ParsedHost host = report.host(ip);
        if (!hostName.equals(ip)) host.hostname = hostName;

        ExecutorService pool = Executors.newFixedThreadPool(24);
        try {
            Map<Integer, Future<String>> results = new LinkedHashMap<>();
            for (Integer port : COMMON_PORTS.keySet()) {
                results.put(port, pool.submit(() -> probe(address, port)));
            }
            for (Map.Entry<Integer, Future<String>> e : results.entrySet()) {
                String banner = e.getValue().get();
                if (banner == null) continue;  // closed / filtered

                int port = e.getKey();
                ParsedService svc = host.service(port, "tcp");
                svc.name = COMMON_PORTS.get(port);
                svc.status = "open";
                if (!banner.isBlank()) svc.version = banner;
                addPortFindings(svc, port, banner);
            }
        } finally {
            pool.shutdownNow();
        }
        return report;
    }

    // Returns null when closed, "" when open without banner, or the banner text
    private String probe(InetAddress address, int port) {
        try (Socket socket = new Socket()) {
            socket.connect(new InetSocketAddress(address, port), CONNECT_TIMEOUT_MS);
            socket.setSoTimeout(500);
            try {
                InputStream in = socket.getInputStream();
                byte[] buf = new byte[160];
                int n = in.read(buf);
                if (n > 0) {
                    String text = new String(buf, 0, n, StandardCharsets.ISO_8859_1)
                            .replaceAll("[^\\x20-\\x7E]", " ").trim();
                    return text.length() > 120 ? text.substring(0, 120) : text;
                }
            } catch (Exception ignored) {
                // Many services wait for the client to speak first
            }
            return "";
        } catch (Exception e) {
            return null;
        }
    }

    private void addPortFindings(ParsedService svc, int port, String banner) {
        switch (port) {
            case 23 -> svc.vulns.add(vuln("Telnet Service Exposed", "High",
                    "Telnet transmits credentials and session data in cleartext and is frequently targeted by brute-force attacks.",
                    "Disable Telnet and use SSH for remote administration.", "CWE-319"));
            case 21 -> svc.vulns.add(vuln("FTP Service Exposed (Cleartext Protocol)", "Medium",
                    "FTP sends credentials and files without encryption. Anonymous login may also be enabled.",
                    "Replace FTP with SFTP/FTPS or restrict access to trusted networks.", "CWE-319"));
            case 139, 445 -> svc.vulns.add(vuln("SMB Service Exposed", "High",
                    "SMB is reachable from the scanning location. Exposed SMB has been abused by worms such as WannaCry (MS17-010).",
                    "Block SMB (139/445) at the network perimeter and disable SMBv1.", "CWE-284"));
            case 135 -> svc.vulns.add(vuln("MS-RPC Endpoint Mapper Exposed", "Medium",
                    "The Microsoft RPC endpoint mapper discloses registered services and widens the attack surface.",
                    "Restrict port 135 with a host or network firewall.", "CWE-200"));
            case 3389 -> svc.vulns.add(vuln("Remote Desktop (RDP) Exposed", "Medium",
                    "RDP is reachable and may be targeted by credential stuffing or RDP vulnerabilities (e.g. BlueKeep).",
                    "Expose RDP only through a VPN / gateway and enforce Network Level Authentication and MFA.", "CWE-284"));
            case 5900 -> svc.vulns.add(vuln("VNC Service Exposed", "High",
                    "VNC often uses weak or no authentication and transmits screen contents without strong encryption.",
                    "Disable VNC or tunnel it over SSH/VPN with strong authentication.", "CWE-284"));
            case 5985 -> svc.vulns.add(vuln("WinRM Service Exposed", "Medium",
                    "Windows Remote Management over HTTP is reachable from the scanning location.",
                    "Restrict WinRM to management networks and prefer HTTPS (5986).", "CWE-284"));
            case 2375 -> svc.vulns.add(vuln("Docker Remote API Exposed Without TLS", "Critical",
                    "The Docker daemon API on 2375 is unauthenticated and allows full control of the host.",
                    "Bind the Docker API to a UNIX socket or enable TLS client authentication on 2376.", "CWE-306"));
            case 3306, 5432, 1433, 1521, 27017 -> svc.vulns.add(vuln(
                    "Database Service Exposed (" + COMMON_PORTS.get(port) + ")", "High",
                    "A database listener is reachable from the network. Databases should not be exposed beyond the application tier.",
                    "Bind the database to localhost/private interfaces and restrict access with firewall rules.", "CWE-668"));
            case 6379, 9200, 11211 -> svc.vulns.add(vuln(
                    "Data Store Without Default Authentication Exposed (" + COMMON_PORTS.get(port) + ")", "High",
                    COMMON_PORTS.get(port) + " does not require authentication by default and is a common data-leak source.",
                    "Enable authentication, bind to private interfaces and firewall the port.", "CWE-306"));
            case 111, 2049 -> svc.vulns.add(vuln("RPC / NFS Service Exposed", "Medium",
                    "rpcbind/NFS is reachable and may disclose or export file systems.",
                    "Restrict NFS exports and firewall rpcbind from untrusted networks.", "CWE-200"));
            case 25, 110, 143 -> svc.vulns.add(vuln("Cleartext Mail Protocol Enabled", "Low",
                    "A mail service accepts unencrypted connections, which may expose credentials.",
                    "Enforce STARTTLS or use the TLS-wrapped ports (465/993/995).", "CWE-319"));
            default -> {
            }
        }
        if (banner != null && banner.matches(".*\\d+\\.\\d+.*")) {
            ParsedVuln v = vuln("Service Version Disclosed in Banner", "Informational",
                    "The service announces its product and version, which helps attackers match known exploits.",
                    "Suppress or genericise version banners where the software allows it.", "CWE-200");
            v.data = "Banner: " + banner;
            svc.vulns.add(v);
        }
    }

    // ------------------------------------------------------------------ HTTP security audit

    public ParsedReport httpScan(String target) throws Exception {
        String url = target.trim();
        List<String> candidates = new ArrayList<>();
        if (url.matches("(?i)^https?://.*")) {
            candidates.add(url);
        } else {
            candidates.add("https://" + url);
            candidates.add("http://" + url);
        }

        ParsedReport report = new ParsedReport("cyberpro-webscan");
        HttpClient client = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(6))
                .followRedirects(HttpClient.Redirect.NEVER)
                .build();

        Exception lastError = null;
        for (String candidate : candidates) {
            ParserUtil.UrlParts parts = ParserUtil.parseUrl(candidate);
            if (parts == null) continue;
            try {
                auditUrl(client, URI.create(candidate), parts, report);
                return report;
            } catch (SSLException ssl) {
                // Certificate or protocol problem: record it, then fall back to plain HTTP if available
                ParsedService svc = serviceFor(report, parts);
                ParsedVuln v = webVuln("TLS Handshake / Certificate Validation Failed", "High",
                        "The HTTPS endpoint could not be validated: " + ssl.getMessage()
                                + ". Clients may be exposed to man-in-the-middle attacks or see security warnings.",
                        "Install a valid certificate from a trusted CA that matches the hostname, and support TLS 1.2+.",
                        "CWE-295", parts);
                svc.vulns.add(v);
                lastError = ssl;
            } catch (Exception ex) {
                lastError = ex;
            }
        }
        if (report.vulnCount() > 0) {
            return report;
        }
        throw new IllegalStateException("Target did not respond over HTTP/HTTPS"
                + (lastError == null ? "" : ": " + lastError.getMessage()));
    }

    private void auditUrl(HttpClient client, URI start, ParserUtil.UrlParts startParts, ParsedReport report)
            throws Exception {
        URI current = start;
        HttpResponse<InputStream> response = null;
        List<String> chain = new ArrayList<>();
        boolean httpRedirectsToHttps = false;

        // Follow up to 5 redirects manually so we can see each hop
        for (int hop = 0; hop < 6; hop++) {
            HttpRequest request = HttpRequest.newBuilder(current)
                    .timeout(Duration.ofSeconds(10))
                    .header("User-Agent", "CyberPro-Scanner/1.0 (+authorized security assessment)")
                    .GET().build();
            response = client.send(request, HttpResponse.BodyHandlers.ofInputStream());
            chain.add(response.statusCode() + " " + current);
            int code = response.statusCode();
            String location = response.headers().firstValue("location").orElse(null);
            if (code >= 300 && code < 400 && location != null && hop < 5) {
                URI next = current.resolve(location);
                if ("http".equals(current.getScheme()) && "https".equals(next.getScheme())) {
                    httpRedirectsToHttps = true;
                }
                response.body().close();
                current = next;
                continue;
            }
            break;
        }

        String body = readLimited(response.body(), 65536);
        HttpHeaders headers = response.headers();
        ParserUtil.UrlParts parts = ParserUtil.parseUrl(current.toString());
        ParsedService svc = serviceFor(report, parts);
        svc.version = headers.firstValue("server").orElse(null);

        String headerDump = dumpHeaders(response.statusCode(), headers);
        boolean https = "https".equalsIgnoreCase(current.getScheme());

        if (!https) {
            ParsedVuln v = webVuln(httpRedirectsToHttps ? "Initial Request Served Over HTTP" : "Site Served Over Cleartext HTTP",
                    httpRedirectsToHttps ? "Low" : "Medium",
                    "The application is reachable over unencrypted HTTP. Credentials and session cookies can be intercepted on the network.",
                    "Serve the site exclusively over HTTPS and redirect all HTTP traffic to HTTPS.", "CWE-319", parts);
            v.response = headerDump;
            svc.vulns.add(v);
        }

        if (https) {
            String hsts = header(headers, "strict-transport-security");
            if (hsts == null) {
                addHeaderVuln(svc, parts, headerDump, "Missing HTTP Strict-Transport-Security Header", "Medium",
                        "Without HSTS, browsers may be downgraded to HTTP by an active attacker (SSL stripping).",
                        "Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains'.", "CWE-319");
            } else if (maxAge(hsts) < 15552000) {
                addHeaderVuln(svc, parts, headerDump, "HSTS max-age Too Short", "Low",
                        "The HSTS policy max-age is below 180 days (" + hsts + ").",
                        "Use a max-age of at least 31536000 seconds.", "CWE-319");
            }
        }

        String csp = header(headers, "content-security-policy");
        if (csp == null) {
            addHeaderVuln(svc, parts, headerDump, "Missing Content-Security-Policy Header", "Medium",
                    "No CSP is set, so the browser has no defence-in-depth against cross-site scripting and data injection.",
                    "Define a restrictive Content-Security-Policy (e.g. default-src 'self').", "CWE-693");
        }
        if (header(headers, "x-frame-options") == null && (csp == null || !csp.contains("frame-ancestors"))) {
            addHeaderVuln(svc, parts, headerDump, "Clickjacking Protection Missing", "Medium",
                    "Neither X-Frame-Options nor CSP frame-ancestors is set; the page can be framed by malicious sites.",
                    "Add 'X-Frame-Options: DENY' or 'Content-Security-Policy: frame-ancestors 'none''.", "CWE-1021");
        }
        if (!"nosniff".equalsIgnoreCase(String.valueOf(header(headers, "x-content-type-options")))) {
            addHeaderVuln(svc, parts, headerDump, "Missing X-Content-Type-Options Header", "Low",
                    "Browsers may MIME-sniff responses into executable content types.",
                    "Add 'X-Content-Type-Options: nosniff'.", "CWE-693");
        }
        if (header(headers, "referrer-policy") == null) {
            addHeaderVuln(svc, parts, headerDump, "Missing Referrer-Policy Header", "Informational",
                    "Full URLs (including tokens in query strings) may leak to third parties via the Referer header.",
                    "Add 'Referrer-Policy: strict-origin-when-cross-origin' or stricter.", "CWE-200");
        }
        if (header(headers, "permissions-policy") == null) {
            addHeaderVuln(svc, parts, headerDump, "Missing Permissions-Policy Header", "Informational",
                    "Powerful browser features (camera, geolocation, ...) are not explicitly restricted.",
                    "Add a Permissions-Policy header that disables unused features.", "CWE-693");
        }

        String server = header(headers, "server");
        if (server != null && server.matches(".*\\d.*")) {
            addHeaderVuln(svc, parts, headerDump, "Server Version Disclosure", "Low",
                    "The Server header reveals product and version: '" + server + "'.",
                    "Configure the web server to send a generic Server header.", "CWE-200");
        }
        String poweredBy = header(headers, "x-powered-by");
        if (poweredBy != null) {
            addHeaderVuln(svc, parts, headerDump, "Technology Disclosure via X-Powered-By", "Low",
                    "The X-Powered-By header reveals the framework: '" + poweredBy + "'.",
                    "Remove the X-Powered-By header.", "CWE-200");
        }
        String acao = header(headers, "access-control-allow-origin");
        if ("*".equals(acao)) {
            boolean creds = "true".equalsIgnoreCase(header(headers, "access-control-allow-credentials"));
            addHeaderVuln(svc, parts, headerDump, "Permissive CORS Policy", creds ? "High" : "Low",
                    "Access-Control-Allow-Origin is '*'" + (creds ? " together with credentials." : "."),
                    "Allow only trusted origins in Access-Control-Allow-Origin.", "CWE-942");
        }

        // Cookie flags
        List<String> noSecure = new ArrayList<>(), noHttpOnly = new ArrayList<>(), noSameSite = new ArrayList<>();
        for (String cookie : headers.allValues("set-cookie")) {
            String name = cookie.split("=", 2)[0].trim();
            String lower = cookie.toLowerCase(Locale.ROOT);
            if (https && !lower.contains("; secure") && !lower.contains(";secure")) noSecure.add(name);
            if (!lower.contains("httponly")) noHttpOnly.add(name);
            if (!lower.contains("samesite")) noSameSite.add(name);
        }
        if (!noSecure.isEmpty()) {
            addHeaderVuln(svc, parts, headerDump, "Cookie Without Secure Flag", "Medium",
                    "Cookies " + noSecure + " can be sent over unencrypted connections.",
                    "Set the Secure attribute on all cookies.", "CWE-614");
        }
        if (!noHttpOnly.isEmpty()) {
            addHeaderVuln(svc, parts, headerDump, "Cookie Without HttpOnly Flag", "Medium",
                    "Cookies " + noHttpOnly + " are readable by JavaScript, so XSS can steal sessions.",
                    "Set the HttpOnly attribute on session cookies.", "CWE-1004");
        }
        if (!noSameSite.isEmpty()) {
            addHeaderVuln(svc, parts, headerDump, "Cookie Without SameSite Attribute", "Low",
                    "Cookies " + noSameSite + " have no SameSite attribute, weakening CSRF protection.",
                    "Set SameSite=Lax or Strict on cookies.", "CWE-1275");
        }

        if (body != null && body.contains("<title>Index of /")) {
            addHeaderVuln(svc, parts, headerDump, "Directory Listing Enabled", "Medium",
                    "The web server returns an automatic directory index, exposing file names.",
                    "Disable directory listing (e.g. 'Options -Indexes').", "CWE-548");
        }

        // Informational record of what was fetched
        ParsedVuln summary = webVuln("HTTP Endpoint Fingerprint", "Informational",
                "Response received with status " + response.statusCode() + ". Redirect chain:\n" + String.join("\n", chain),
                null, null, parts);
        summary.response = headerDump;
        summary.statusCode = response.statusCode();
        svc.vulns.add(summary);
    }

    // ------------------------------------------------------------------ helpers

    private ParsedService serviceFor(ParsedReport report, ParserUtil.UrlParts parts) throws Exception {
        String ip;
        try {
            ip = InetAddress.getByName(parts.host).getHostAddress();
        } catch (Exception e) {
            ip = parts.host;
        }
        ParsedHost host = report.host(ip);
        if (!parts.host.equals(ip)) host.hostname = parts.host;
        ParsedService svc = host.service(parts.port, "tcp");
        svc.name = parts.scheme;
        return svc;
    }

    private void addHeaderVuln(ParsedService svc, ParserUtil.UrlParts parts, String headerDump, String title,
                               String severity, String description, String resolution, String cwe) {
        ParsedVuln v = webVuln(title, severity, description, resolution, cwe, parts);
        v.response = headerDump;
        svc.vulns.add(v);
    }

    private ParsedVuln webVuln(String title, String severity, String description, String resolution,
                               String cwe, ParserUtil.UrlParts parts) {
        ParsedVuln v = vuln(title, severity, description, resolution, cwe);
        v.web = true;
        v.website = parts.scheme + "://" + parts.host
                + (parts.port == 80 || parts.port == 443 ? "" : ":" + parts.port);
        v.path = parts.path;
        v.method = "GET";
        v.request = "GET " + parts.path + " HTTP/1.1\nHost: " + parts.host + "\nUser-Agent: CyberPro-Scanner/1.0";
        v.tags = "live-scan";
        return v;
    }

    private ParsedVuln vuln(String title, String severity, String description, String resolution, String cwe) {
        ParsedVuln v = new ParsedVuln();
        v.title = title;
        v.severity = severity;
        v.description = description;
        v.resolution = resolution;
        v.cwe = cwe;
        v.tags = "live-scan";
        if (cwe != null) {
            v.refs.add("https://cwe.mitre.org/data/definitions/" + cwe.replace("CWE-", "") + ".html");
        }
        return v;
    }

    private static String header(HttpHeaders headers, String name) {
        return headers.firstValue(name).orElse(null);
    }

    private static long maxAge(String hsts) {
        for (String part : hsts.split(";")) {
            String p = part.trim().toLowerCase(Locale.ROOT);
            if (p.startsWith("max-age=")) {
                try {
                    return Long.parseLong(p.substring(8).replace("\"", "").trim());
                } catch (NumberFormatException e) {
                    return 0;
                }
            }
        }
        return 0;
    }

    private static String dumpHeaders(int status, HttpHeaders headers) {
        StringBuilder sb = new StringBuilder("HTTP ").append(status).append('\n');
        headers.map().forEach((k, values) -> values.forEach(v -> sb.append(k).append(": ").append(v).append('\n')));
        return sb.toString();
    }

    private static String readLimited(InputStream in, int max) {
        try (in) {
            byte[] data = in.readNBytes(max);
            return new String(data, StandardCharsets.UTF_8);
        } catch (Exception e) {
            return null;
        }
    }

    // Accepts "host", "host:port", "http://host:port/path" and returns just the host
    static String extractHost(String target) {
        String t = target.trim();
        ParserUtil.UrlParts parts = ParserUtil.parseUrl(t.contains("://") ? t : "tcp://" + t);
        if (parts != null && parts.host != null) {
            return parts.host;
        }
        return t.replaceAll("[:/].*$", "");
    }
}
