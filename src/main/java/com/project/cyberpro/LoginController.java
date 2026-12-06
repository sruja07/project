package com.project.cyberpro;

import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;

import com.project.cyberpro.entity.ActivityLog;
import com.project.cyberpro.entity.Credential;
import com.project.cyberpro.entity.Host;
import com.project.cyberpro.entity.NetService;
import com.project.cyberpro.entity.Project;
import com.project.cyberpro.entity.vulnerability;

@Controller
public class LoginController {

    private final VulnerabilityRepository vulnerabilityRepository;
    private final UserRepository userRepository;
    private final HostRepository hostRepository;
    private final NetServiceRepository serviceRepository;
    private final CredentialRepository credentialRepository;
    private final ActivityLogRepository activityLogRepository;
    private final AccessService accessService;

    public LoginController(VulnerabilityRepository vulnerabilityRepository,
                           UserRepository userRepository,
                           HostRepository hostRepository,
                           NetServiceRepository serviceRepository,
                           CredentialRepository credentialRepository,
                           ActivityLogRepository activityLogRepository,
                           AccessService accessService) {
        this.vulnerabilityRepository = vulnerabilityRepository;
        this.userRepository = userRepository;
        this.hostRepository = hostRepository;
        this.serviceRepository = serviceRepository;
        this.credentialRepository = credentialRepository;
        this.activityLogRepository = activityLogRepository;
        this.accessService = accessService;
    }

    @GetMapping("/login")
    public String login() {
        return "login";
    }

    @GetMapping("/dashboard")
    public String dashboard(Authentication authentication) {

        if (authentication.getAuthorities().stream()
                .anyMatch(a -> a.getAuthority().equals("ROLE_ADMIN"))) {

            return "redirect:/admin/dashboard";
        }

        if (authentication.getAuthorities().stream()
                .anyMatch(a -> a.getAuthority().equals("ROLE_USER"))) {

            return "redirect:/user/dashboard";
        }

        return "redirect:/login?error=true";
    }

    @GetMapping("/admin/dashboard")
    public String adminDashboard(Authentication authentication, Model model) {
        populateDashboardStats(model, authentication);
        model.addAttribute("userCount", userRepository.count());
        return "admin-dashboard";
    }

    @GetMapping("/user/dashboard")
    public String userDashboard(Authentication authentication, Model model) {
        populateDashboardStats(model, authentication);
        return "user-dashboard";
    }

    // Shown when a user accesses a restricted page (403 Forbidden).
    // Any method, because a denied POST (e.g. a delete button) is forwarded here as a POST.
    @RequestMapping("/access-denied")
    public String accessDenied() {
        return "access-denied";
    }

    // Shared helper to populate KPI cards, severity bar, inventory stats and the activity feed.
    // ADMIN sees everything; USER sees assigned workspaces plus unassigned (shared) data.
    private void populateDashboardStats(Model model, Authentication authentication) {
        List<vulnerability> allVulns = accessService.filter(authentication,
                vulnerabilityRepository.findAll(), vulnerability::getProject);

        long totalVulns = allVulns.size();
        long openVulns = allVulns.stream()
                .filter(v -> "Open".equalsIgnoreCase(v.getStatus())
                          || "In Progress".equalsIgnoreCase(v.getStatus())
                          || "Re-opened".equalsIgnoreCase(v.getStatus()))
                .count();
        long resolvedVulns = allVulns.stream()
                .filter(v -> "Resolved".equalsIgnoreCase(v.getStatus())
                          || "Closed".equalsIgnoreCase(v.getStatus()))
                .count();
        long confirmedVulns = allVulns.stream().filter(vulnerability::isConfirmedFlag).count();

        Map<String, Long> severity = AssetController.severityCounts(allVulns);
        long criticalCount = severity.get("Critical");
        long highCount = severity.get("High");
        long mediumCount = severity.get("Medium");
        long lowCount = severity.get("Low");
        long infoCount = severity.get("Informational");

        long remediationRate = totalVulns == 0 ? 0 : Math.round((resolvedVulns * 100.0) / totalVulns);

        List<Project> projects = accessService.visibleProjects(authentication);

        List<vulnerability> recentVulns = allVulns.stream()
                .sorted(Comparator.comparing(vulnerability::getId, Comparator.nullsLast(Comparator.reverseOrder())))
                .limit(6)
                .toList();

        // Asset inventory
        List<Host> hosts = accessService.filter(authentication, hostRepository.findAll(), Host::getProject);
        List<NetService> services = accessService.filter(authentication, serviceRepository.findAll(),
                s -> s.getHost().getProject());
        List<Credential> credentials = accessService.filter(authentication, credentialRepository.findAll(),
                Credential::getProject);

        // Findings by status
        Map<String, Long> statusCounts = new LinkedHashMap<>();
        for (String s : InventoryService.STATUSES) statusCounts.put(s, 0L);
        for (vulnerability v : allVulns) statusCounts.merge(InventoryService.normalizeStatus(v.getStatus()), 1L, Long::sum);

        // Most vulnerable hosts
        Map<Long, Integer> hostVulnCounts = new HashMap<>();
        for (vulnerability v : allVulns) {
            if (v.getHost() != null) hostVulnCounts.merge(v.getHost().getId(), 1, Integer::sum);
        }
        List<Host> topHosts = hosts.stream()
                .filter(h -> hostVulnCounts.containsKey(h.getId()))
                .sorted(Comparator.comparing((Host h) -> hostVulnCounts.get(h.getId())).reversed())
                .limit(5).toList();

        // Most common services (port/name)
        Map<String, Integer> serviceSummary = new HashMap<>();
        for (NetService s : services) {
            serviceSummary.merge(s.getPort() + "/" + s.getProtocol() + (s.getName() == null ? "" : " " + s.getName()),
                    1, Integer::sum);
        }
        List<Map.Entry<String, Integer>> topServices = serviceSummary.entrySet().stream()
                .sorted(Map.Entry.<String, Integer>comparingByValue().reversed()).limit(5).toList();

        List<ActivityLog> activity = accessService.filter(authentication,
                activityLogRepository.findTop200ByOrderByIdDesc(), ActivityLog::getProject)
                .stream().limit(8).toList();

        model.addAttribute("totalVulns", totalVulns);
        model.addAttribute("openVulns", openVulns);
        model.addAttribute("criticalHighCount", criticalCount + highCount);
        model.addAttribute("remediationRate", remediationRate);
        model.addAttribute("confirmedVulns", confirmedVulns);

        model.addAttribute("criticalCount", criticalCount);
        model.addAttribute("highCount", highCount);
        model.addAttribute("mediumCount", mediumCount);
        model.addAttribute("lowCount", lowCount);
        model.addAttribute("infoCount", infoCount);

        model.addAttribute("criticalPct", percentOf(criticalCount, totalVulns));
        model.addAttribute("highPct", percentOf(highCount, totalVulns));
        model.addAttribute("mediumPct", percentOf(mediumCount, totalVulns));
        model.addAttribute("lowPct", percentOf(lowCount, totalVulns));
        model.addAttribute("infoPct", percentOf(infoCount, totalVulns));

        model.addAttribute("projects", projects);
        model.addAttribute("projectCount", projects.size());
        model.addAttribute("recentVulns", recentVulns);

        model.addAttribute("hostCount", hosts.size());
        model.addAttribute("serviceCount", services.size());
        model.addAttribute("credentialCount", credentials.size());
        model.addAttribute("statusCounts", statusCounts);
        model.addAttribute("statusMax", statusCounts.values().stream().mapToLong(Long::longValue).max().orElse(1));
        model.addAttribute("topHosts", topHosts);
        model.addAttribute("hostVulnCounts", hostVulnCounts);
        model.addAttribute("topServices", topServices);
        model.addAttribute("activity", activity);
    }

    private long percentOf(long count, long total) {
        return total == 0 ? 0 : Math.round((count * 100.0) / total);
    }
}
