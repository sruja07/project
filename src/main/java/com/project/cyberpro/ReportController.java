package com.project.cyberpro;

import java.io.IOException;
import java.io.PrintWriter;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.stream.Collectors;

import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.project.cyberpro.entity.Host;
import com.project.cyberpro.entity.NetService;
import com.project.cyberpro.entity.Project;
import com.project.cyberpro.entity.vulnerability;

import jakarta.servlet.http.HttpServletResponse;

@Controller
public class ReportController {

    private final VulnerabilityRepository vulnerabilityRepository;
    private final HostRepository hostRepository;
    private final NetServiceRepository serviceRepository;
    private final AccessService accessService;
    private final ActivityService activityService;
    private final ObjectMapper jsonMapper = new ObjectMapper().enable(SerializationFeature.INDENT_OUTPUT);

    public ReportController(VulnerabilityRepository vulnerabilityRepository,
                            HostRepository hostRepository,
                            NetServiceRepository serviceRepository,
                            AccessService accessService,
                            ActivityService activityService) {
        this.vulnerabilityRepository = vulnerabilityRepository;
        this.hostRepository = hostRepository;
        this.serviceRepository = serviceRepository;
        this.accessService = accessService;
        this.activityService = activityService;
    }

    @GetMapping("/user/reports")
    public String showReports(@RequestParam(required = false) Long projectId,
                              Authentication authentication, Model model) {
        List<vulnerability> vulns = scopedVulns(authentication, projectId);
        Map<String, Long> counts = AssetController.severityCounts(vulns);

        model.addAttribute("totalCount", vulns.size());
        model.addAttribute("criticalCount", counts.get("Critical"));
        model.addAttribute("highCount", counts.get("High"));
        model.addAttribute("mediumCount", counts.get("Medium"));
        model.addAttribute("lowCount", counts.get("Low"));
        model.addAttribute("infoCount", counts.get("Informational"));
        model.addAttribute("vulnerabilities", vulns.stream()
                .sorted(Comparator.comparingInt(vulnerability::getSeverityRank).reversed()).toList());
        model.addAttribute("projects", accessService.visibleProjects(authentication));
        model.addAttribute("selectedProjectId", projectId);
        model.addAttribute("severities", InventoryService.SEVERITIES);
        return "reports";
    }

    // Export recorded vulnerabilities as a downloadable CSV file (optionally one workspace)
    @GetMapping("/user/reports/export")
    public void exportCsv(@RequestParam(required = false) Long projectId,
                          Authentication authentication,
                          HttpServletResponse response) throws IOException {
        response.setContentType("text/csv; charset=UTF-8");
        response.setHeader("Content-Disposition", "attachment; filename=\"cyberpro-vulnerabilities-report.csv\"");

        List<vulnerability> vulnerabilities = scopedVulns(authentication, projectId);

        PrintWriter writer = response.getWriter();
        // First 8 columns are unchanged from the original export; Faraday-style columns follow
        writer.println("ID,Title,Project,Affected Asset,Severity,Status,Description,Created At,"
                + "Host,Hostname,Port,Protocol,Service,Type,CVE,CWE,CVSS,Confirmed,Resolution,References,Tags,Tool,"
                + "Website,Path,Method");

        for (vulnerability v : vulnerabilities) {
            String projectName = (v.getProject() != null) ? v.getProject().getName() : "";
            String createdAt = (v.getCreatedAt() != null) ? v.getCreatedAt().toString() : "";
            Host h = v.getHost();
            NetService s = v.getService();

            writer.println(
                v.getId() + ","
                + escapeCsv(v.getTitle()) + ","
                + escapeCsv(projectName) + ","
                + escapeCsv(v.getAffectedAsset()) + ","
                + escapeCsv(v.getSeverity()) + ","
                + escapeCsv(v.getStatus()) + ","
                + escapeCsv(v.getDescription()) + ","
                + escapeCsv(createdAt) + ","
                + escapeCsv(h == null ? null : h.getIp()) + ","
                + escapeCsv(h == null ? null : h.getHostname()) + ","
                + escapeCsv(s == null ? null : String.valueOf(s.getPort())) + ","
                + escapeCsv(s == null ? null : s.getProtocol()) + ","
                + escapeCsv(s == null ? null : s.getName()) + ","
                + escapeCsv(v.isWeb() ? "Web" : "Network") + ","
                + escapeCsv(v.getCve()) + ","
                + escapeCsv(v.getCwe()) + ","
                + escapeCsv(v.getCvssScore() == null ? null : String.valueOf(v.getCvssScore())) + ","
                + escapeCsv(v.isConfirmedFlag() ? "true" : "false") + ","
                + escapeCsv(v.getResolution()) + ","
                + escapeCsv(v.getRefs()) + ","
                + escapeCsv(v.getTags()) + ","
                + escapeCsv(v.getToolName()) + ","
                + escapeCsv(v.getWebsite()) + ","
                + escapeCsv(v.getPath()) + ","
                + escapeCsv(v.getMethod())
            );
        }
        writer.flush();
        activityService.log(authentication.getName(), "EXPORT", "Report", null,
                "Exported " + vulnerabilities.size() + " finding(s) to CSV", null);
    }

    // Full workspace export (hosts, services, findings) that can be re-imported via Import Reports
    @GetMapping("/user/reports/export/json")
    public void exportJson(@RequestParam(required = false) Long projectId,
                           Authentication authentication,
                           HttpServletResponse response) throws IOException {
        Project project = projectId == null ? null : accessService.resolveProject(authentication, projectId);
        List<vulnerability> vulns = scopedVulns(authentication, projectId);
        List<Host> hosts = accessService.filter(authentication, hostRepository.findAll(), Host::getProject).stream()
                .filter(h -> projectId == null || (h.getProject() != null && projectId.equals(h.getProject().getId())))
                .toList();

        Map<String, Object> root = new LinkedHashMap<>();
        root.put("format", "cyberpro-workspace");
        root.put("version", 1);
        root.put("exportedAt", LocalDateTime.now().toString());
        root.put("exportedBy", authentication.getName());
        if (project != null) {
            Map<String, Object> ws = new LinkedHashMap<>();
            ws.put("id", project.getId());
            ws.put("name", project.getName());
            ws.put("description", project.getDescription());
            ws.put("customer", project.getCustomer());
            ws.put("scope", project.getScope());
            ws.put("targetUrl", project.getTargetUrl());
            root.put("workspace", ws);
        }

        List<Map<String, Object>> hostList = new ArrayList<>();
        for (Host h : hosts) {
            Map<String, Object> hm = new LinkedHashMap<>();
            hm.put("ip", h.getIp());
            hm.put("hostname", h.getHostname());
            hm.put("os", h.getOs());
            hm.put("mac", h.getMac());
            hm.put("description", h.getDescription());
            hm.put("owned", h.isOwnedFlag());
            List<Map<String, Object>> svcList = new ArrayList<>();
            for (NetService s : serviceRepository.findByHostId(h.getId())) {
                Map<String, Object> sm = new LinkedHashMap<>();
                sm.put("port", s.getPort());
                sm.put("protocol", s.getProtocol());
                sm.put("name", s.getName());
                sm.put("status", s.getStatus());
                sm.put("version", s.getVersion());
                svcList.add(sm);
            }
            hm.put("services", svcList);
            hostList.add(hm);
        }
        root.put("hosts", hostList);

        List<Map<String, Object>> vulnList = new ArrayList<>();
        for (vulnerability v : vulns) {
            Map<String, Object> vm = new LinkedHashMap<>();
            vm.put("title", v.getTitle());
            vm.put("severity", v.getSeverity());
            vm.put("status", v.getStatus());
            vm.put("type", v.isWeb() ? "VulnerabilityWeb" : "Vulnerability");
            vm.put("description", v.getDescription());
            vm.put("resolution", v.getResolution());
            vm.put("cve", v.getCve());
            vm.put("cwe", v.getCwe());
            vm.put("cvssScore", v.getCvssScore());
            vm.put("cvssVector", v.getCvssVector());
            vm.put("refs", v.getRefList());
            vm.put("tags", v.getTags());
            vm.put("confirmed", v.isConfirmedFlag());
            vm.put("host", v.getHost() == null ? null : v.getHost().getIp());
            vm.put("port", v.getService() == null ? null : v.getService().getPort());
            vm.put("protocol", v.getService() == null ? null : v.getService().getProtocol());
            vm.put("affectedAsset", v.getAffectedAsset());
            vm.put("website", v.getWebsite());
            vm.put("path", v.getPath());
            vm.put("method", v.getMethod());
            vm.put("params", v.getParams());
            vm.put("statusCode", v.getStatusCode());
            vm.put("data", v.getEvidenceData());
            vm.put("request", v.getRequest());
            vm.put("response", v.getResponse());
            vm.put("tool", v.getToolName());
            vm.put("externalId", v.getExternalId());
            vm.put("createdAt", v.getCreatedAt() == null ? null : v.getCreatedAt().toString());
            vulnList.add(vm);
        }
        root.put("vulnerabilities", vulnList);

        String fileName = project == null ? "cyberpro-export.json"
                : "cyberpro-" + project.getName().replaceAll("[^A-Za-z0-9]+", "-").toLowerCase() + ".json";
        response.setContentType("application/json; charset=UTF-8");
        response.setHeader("Content-Disposition", "attachment; filename=\"" + fileName + "\"");
        jsonMapper.writeValue(response.getOutputStream(), root);
        activityService.log(authentication.getName(), "EXPORT", "Report", null,
                "Exported workspace JSON (" + hosts.size() + " hosts, " + vulns.size() + " findings)", project);
    }

    // Printable executive report (use the browser's "Save as PDF")
    @GetMapping("/user/reports/executive")
    public String executiveReport(@RequestParam(required = false) Long projectId,
                                  @RequestParam(required = false, defaultValue = "Informational") String minSeverity,
                                  @RequestParam(required = false, defaultValue = "false") boolean includeClosed,
                                  Authentication authentication, Model model) {
        Project project = projectId == null ? null : accessService.resolveProject(authentication, projectId);
        int minRank = vulnerability.severityRank(minSeverity);

        List<vulnerability> vulns = scopedVulns(authentication, projectId).stream()
                .filter(v -> v.getSeverityRank() >= minRank)
                .filter(v -> includeClosed || !("Resolved".equals(v.getStatus()) || "Closed".equals(v.getStatus())))
                .sorted(Comparator.comparingInt(vulnerability::getSeverityRank).reversed()
                        .thenComparing(v -> v.getCvssScore() == null ? 0.0 : -v.getCvssScore()))
                .toList();

        Map<String, Long> severityCounts = AssetController.severityCounts(vulns);
        Map<String, Long> statusCounts = new LinkedHashMap<>();
        for (String s : InventoryService.STATUSES) statusCounts.put(s, 0L);
        for (vulnerability v : vulns) statusCounts.merge(InventoryService.normalizeStatus(v.getStatus()), 1L, Long::sum);

        // Hosts ranked by number of findings
        Map<String, Integer> hostCounts = new HashMap<>();
        Map<String, Integer> hostWorst = new HashMap<>();
        for (vulnerability v : vulns) {
            String key = v.getHost() != null ? v.getHost().getLabel() : (v.getAffectedAsset() == null ? "Unspecified" : v.getAffectedAsset());
            hostCounts.merge(key, 1, Integer::sum);
            hostWorst.merge(key, v.getSeverityRank(), Math::max);
        }
        List<Map<String, Object>> topAssets = hostCounts.entrySet().stream()
                .sorted(Map.Entry.<String, Integer>comparingByValue().reversed()).limit(10)
                .map(e -> {
                    Map<String, Object> m = new HashMap<>();
                    m.put("asset", e.getKey());
                    m.put("count", e.getValue());
                    m.put("worst", rankName(hostWorst.get(e.getKey())));
                    return m;
                }).toList();

        // Most common issues across assets
        Map<String, List<vulnerability>> byTitle = vulns.stream()
                .collect(Collectors.groupingBy(vulnerability::getTitle, LinkedHashMap::new, Collectors.toList()));
        List<Map<String, Object>> topIssues = byTitle.entrySet().stream()
                .sorted((a, b) -> b.getValue().size() - a.getValue().size()).limit(10)
                .map(e -> {
                    Map<String, Object> m = new HashMap<>();
                    m.put("title", e.getKey());
                    m.put("count", e.getValue().size());
                    m.put("severity", e.getValue().get(0).getSeverity());
                    return m;
                }).toList();

        double avgCvss = vulns.stream().map(vulnerability::getCvssScore).filter(Objects::nonNull)
                .mapToDouble(Double::doubleValue).average().orElse(0.0);
        long assetCount = vulns.stream().map(v -> v.getHost() != null ? "h" + v.getHost().getId() : "a" + v.getAffectedAsset())
                .distinct().count();

        String overallRisk = severityCounts.get("Critical") > 0 ? "Critical"
                : severityCounts.get("High") > 0 ? "High"
                : severityCounts.get("Medium") > 0 ? "Medium"
                : severityCounts.get("Low") > 0 ? "Low" : "Informational";

        model.addAttribute("project", project);
        model.addAttribute("vulns", vulns);
        model.addAttribute("severityCounts", severityCounts);
        model.addAttribute("statusCounts", statusCounts);
        model.addAttribute("severities", InventoryService.SEVERITIES);
        model.addAttribute("topAssets", topAssets);
        model.addAttribute("topIssues", topIssues);
        model.addAttribute("avgCvss", String.format("%.1f", avgCvss));
        model.addAttribute("assetCount", assetCount);
        model.addAttribute("overallRisk", overallRisk);
        model.addAttribute("maxSeverityCount", severityCounts.values().stream().mapToLong(Long::longValue).max().orElse(1));
        model.addAttribute("generatedAt", LocalDateTime.now().withNano(0).toString().replace('T', ' '));
        model.addAttribute("generatedBy", authentication.getName());
        model.addAttribute("minSeverity", minSeverity);
        model.addAttribute("includeClosed", includeClosed);
        activityService.log(authentication.getName(), "EXPORT", "Report", null,
                "Generated executive report (" + vulns.size() + " findings)", project);
        return "executive-report";
    }

    // Findings visible to the user, optionally restricted to one workspace
    private List<vulnerability> scopedVulns(Authentication authentication, Long projectId) {
        if (projectId != null) {
            accessService.resolveProject(authentication, projectId);
            return vulnerabilityRepository.findByProjectId(projectId);
        }
        return accessService.filter(authentication, vulnerabilityRepository.findAll(), vulnerability::getProject);
    }

    private static String rankName(Integer rank) {
        if (rank == null) return "Informational";
        return switch (rank) {
            case 5 -> "Critical";
            case 4 -> "High";
            case 3 -> "Medium";
            case 2 -> "Low";
            default -> "Informational";
        };
    }

    private String escapeCsv(String value) {
        if (value == null) {
            return "\"\"";
        }
        String escaped = value.replace("\"", "\"\"");
        // Neutralise spreadsheet formula injection (=, +, -, @ at the start of a cell)
        if (!escaped.isEmpty() && "=+-@".indexOf(escaped.charAt(0)) >= 0) {
            escaped = "'" + escaped;
        }
        return "\"" + escaped + "\"";
    }
}
