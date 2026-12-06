package com.project.cyberpro;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;

import com.project.cyberpro.entity.CommandRun;
import com.project.cyberpro.entity.Host;
import com.project.cyberpro.entity.Project;
import com.project.cyberpro.entity.vulnerability;
import com.project.cyberpro.importer.ImportService;
import com.project.cyberpro.importer.ParsedReport;

@Controller
public class ScanController {

    // Live agents (real network checks)
    public static final String LIVE_HTTP = "Live: HTTP Security Audit";
    public static final String LIVE_PORTS = "Live: TCP Port Discovery";
    public static final String LIVE_FULL = "Live: Full (Ports + HTTP)";

    private final VulnerabilityRepository vulnerabilityRepository;
    private final HostRepository hostRepository;
    private final CommandRunRepository commandRunRepository;
    private final AccessService accessService;
    private final ActivityService activityService;
    private final LiveScanner liveScanner;
    private final ImportService importService;
    // Public deployments (CYBERPRO_PUBLIC_MODE=true): only admins may start live network scans
    private final boolean publicMode;

    public ScanController(VulnerabilityRepository vulnerabilityRepository,
                          HostRepository hostRepository,
                          CommandRunRepository commandRunRepository,
                          AccessService accessService,
                          ActivityService activityService,
                          LiveScanner liveScanner,
                          ImportService importService,
                          @Value("${cyberpro.public-mode:false}") boolean publicMode) {
        this.vulnerabilityRepository = vulnerabilityRepository;
        this.hostRepository = hostRepository;
        this.commandRunRepository = commandRunRepository;
        this.accessService = accessService;
        this.activityService = activityService;
        this.liveScanner = liveScanner;
        this.importService = importService;
        this.publicMode = publicMode;
    }

    @GetMapping("/user/scan")
    public String showScanPage(Authentication authentication, Model model) {
        model.addAttribute("liveScansLocked", publicMode && !accessService.isAdmin(authentication));
        model.addAttribute("projects", accessService.visibleProjects(authentication));
        model.addAttribute("recentRuns", accessService.filter(authentication,
                commandRunRepository.findTop100ByOrderByIdDesc(), CommandRun::getProject).stream()
                .filter(r -> "scan".equals(r.getImportSource())).limit(8).toList());
        return "scan";
    }

    @PostMapping("/user/scan")
    public String runScan(@RequestParam String target,
                          @RequestParam(defaultValue = "Quick Web Scan") String scanType,
                          @RequestParam(required = false) Long projectId,
                          Authentication authentication,
                          RedirectAttributes redirectAttributes) {
        if (target == null || target.isBlank()) {
            redirectAttributes.addFlashAttribute("errorMessage", "Target host or URL is required.");
            return "redirect:/user/scan";
        }

        String cleanTarget = target.trim();
        Project project = accessService.resolveProject(authentication, projectId);

        if (scanType.startsWith("Live:")) {
            if (publicMode && !accessService.isAdmin(authentication)) {
                redirectAttributes.addFlashAttribute("errorMessage",
                        "Live scans are limited to administrators on this public deployment. Demo profiles are still available.");
                return "redirect:/user/scan";
            }
            return runLiveScan(cleanTarget, scanType, project, authentication, redirectAttributes);
        }
        return runSimulatedScan(cleanTarget, scanType, project, authentication, redirectAttributes);
    }

    // Real checks: results are stored as hosts / services / findings like an imported report
    private String runLiveScan(String target, String scanType, Project project,
                               Authentication authentication, RedirectAttributes redirectAttributes) {
        LocalDateTime started = LocalDateTime.now();
        ParsedReport combined = new ParsedReport("cyberpro-scanner");
        List<String> errors = new ArrayList<>();

        if (LIVE_PORTS.equals(scanType) || LIVE_FULL.equals(scanType)) {
            try {
                merge(combined, liveScanner.portScan(target));
            } catch (Exception e) {
                errors.add("Port scan: " + e.getMessage());
            }
        }
        if (LIVE_HTTP.equals(scanType) || LIVE_FULL.equals(scanType)) {
            try {
                merge(combined, liveScanner.httpScan(target));
            } catch (Exception e) {
                errors.add("HTTP audit: " + e.getMessage());
            }
        }

        if (combined.hosts.isEmpty()) {
            redirectAttributes.addFlashAttribute("errorMessage", "Scan failed. " + String.join(" ", errors));
            return "redirect:/user/scan";
        }

        CommandRun run = importService.persist(combined, project, authentication.getName(), "scan",
                scanType + " " + target, null, started);

        // Show the findings for the scanned host(s)
        List<vulnerability> findings = new ArrayList<>();
        for (ParsedReport.ParsedHost ph : combined.hosts) {
            Host host = project != null
                    ? hostRepository.findFirstByIpAndProjectId(ph.ip, project.getId()).orElse(null)
                    : hostRepository.findFirstByIpAndProjectIsNull(ph.ip).orElse(null);
            if (host != null) findings.addAll(vulnerabilityRepository.findByHostId(host.getId()));
        }
        findings.sort(Comparator.comparingInt(vulnerability::getSeverityRank).reversed());

        String message = scanType + " completed for " + target + " in " + run.getDurationLabel() + ". "
                + run.getMessage();
        if (!errors.isEmpty()) message += " (Warnings: " + String.join(" ", errors) + ")";
        redirectAttributes.addFlashAttribute("successMessage", message);
        redirectAttributes.addFlashAttribute("scanFindings", findings);
        return "redirect:/user/scan";
    }

    private void merge(ParsedReport into, ParsedReport from) {
        for (ParsedReport.ParsedHost h : from.hosts) {
            ParsedReport.ParsedHost target = into.host(h.ip);
            if (h.hostname != null) target.hostname = h.hostname;
            target.vulns.addAll(h.vulns);
            for (ParsedReport.ParsedService s : h.services) {
                ParsedReport.ParsedService ts = target.service(s.port, s.protocol);
                if (s.name != null) ts.name = s.name;
                if (s.version != null) ts.version = s.version;
                ts.vulns.addAll(s.vulns);
            }
        }
    }

    // Simulated scan (original demo behaviour): adds sample findings for the given target
    private String runSimulatedScan(String cleanTarget, String scanType, Project project,
                                    Authentication authentication, RedirectAttributes redirectAttributes) {
        LocalDateTime started = LocalDateTime.now();
        List<vulnerability> findings = new ArrayList<>();

        if ("Full OWASP Check".equals(scanType)) {
            findings.add(buildFinding("Reflected Cross-Site Scripting (XSS)",
                    "Unsanitized query parameter reflected in response during " + scanType + ".",
                    "High", cleanTarget, project));
            findings.add(buildFinding("SQL Injection Risk in Search Endpoint",
                    "Input validation weakness detected in search parameter handling.",
                    "Critical", cleanTarget, project));
            findings.add(buildFinding("Missing Content-Security-Policy Header",
                    "Response does not include a Content-Security-Policy header.",
                    "Medium", cleanTarget, project));
        } else if ("Network & Headers".equals(scanType)) {
            findings.add(buildFinding("TLS 1.1 Deprecated Protocol Supported",
                    "Server accepts older TLS versions during simulated handshake check.",
                    "Medium", cleanTarget, project));
            findings.add(buildFinding("Missing X-Frame-Options Header",
                    "Clickjacking protection header is absent on target responses.",
                    "Low", cleanTarget, project));
            findings.add(buildFinding("Server Banner Information Disclosure",
                    "HTTP Server header reveals exact software version.",
                    "Informational", cleanTarget, project));
        } else {
            findings.add(buildFinding("Missing Strict-Transport-Security Header",
                    "HSTS header not found during " + scanType + ".",
                    "Medium", cleanTarget, project));
            findings.add(buildFinding("Cookie Without HttpOnly Flag",
                    "Session cookie can potentially be accessed via client-side scripts.",
                    "High", cleanTarget, project));
            findings.add(buildFinding("Directory Listing Enabled on /assets",
                    "Public directory index exposed during simulated path probe.",
                    "Low", cleanTarget, project));
        }
        findings.forEach(f -> f.setCreatedBy(authentication.getName()));

        List<vulnerability> saved = vulnerabilityRepository.saveAll(findings);

        CommandRun run = new CommandRun();
        run.setTool("cyberpro-simulator");
        run.setCommand(scanType + " " + cleanTarget);
        run.setImportSource("scan");
        run.setUsername(authentication.getName());
        run.setProject(project);
        run.setStartedAt(started);
        run.setFinishedAt(LocalDateTime.now());
        run.setVulnsCreated(saved.size());
        run.setMessage("Simulated scan created " + saved.size() + " demo finding(s).");
        commandRunRepository.save(run);
        activityService.log(authentication.getName(), "SCAN", "Command", run.getId(),
                "Simulated " + scanType + " on " + cleanTarget + ": " + saved.size() + " findings", project);

        redirectAttributes.addFlashAttribute("successMessage",
                "Simulated " + scanType + " completed for " + cleanTarget + ". " + saved.size() + " findings saved.");
        redirectAttributes.addFlashAttribute("scanFindings", saved);
        return "redirect:/user/scan";
    }

    private vulnerability buildFinding(String title, String description, String severity,
                                       String affectedAsset, Project project) {
        vulnerability v = new vulnerability();
        v.setTitle(title);
        v.setDescription(description);
        v.setSeverity(severity);
        v.setStatus("Open");
        v.setAffectedAsset(affectedAsset);
        v.setProject(project);
        v.setVulnType("Vulnerability");
        v.setToolName("cyberpro-simulator");
        v.setTags("simulated");
        return v;
    }
}
