package com.project.cyberpro;

import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;

import com.project.cyberpro.entity.Credential;
import com.project.cyberpro.entity.Host;
import com.project.cyberpro.entity.NetService;
import com.project.cyberpro.entity.Project;
import com.project.cyberpro.entity.vulnerability;

/**
 * Asset inventory: Hosts and Services (Faraday "Assets" view).
 */
@Controller
public class AssetController {

    private final HostRepository hostRepository;
    private final NetServiceRepository serviceRepository;
    private final VulnerabilityRepository vulnerabilityRepository;
    private final CredentialRepository credentialRepository;
    private final ActivityLogRepository activityLogRepository;
    private final AccessService accessService;
    private final ActivityService activityService;
    private final InventoryService inventoryService;

    public AssetController(HostRepository hostRepository,
                           NetServiceRepository serviceRepository,
                           VulnerabilityRepository vulnerabilityRepository,
                           CredentialRepository credentialRepository,
                           ActivityLogRepository activityLogRepository,
                           AccessService accessService,
                           ActivityService activityService,
                           InventoryService inventoryService) {
        this.hostRepository = hostRepository;
        this.serviceRepository = serviceRepository;
        this.vulnerabilityRepository = vulnerabilityRepository;
        this.credentialRepository = credentialRepository;
        this.activityLogRepository = activityLogRepository;
        this.accessService = accessService;
        this.activityService = activityService;
        this.inventoryService = inventoryService;
    }

    // ---------------------------------------------------------------- hosts

    @GetMapping("/user/hosts")
    public String listHosts(@RequestParam(required = false) Long projectId,
                            @RequestParam(required = false) String q,
                            @RequestParam(required = false) String flag,
                            Authentication authentication, Model model) {
        List<Host> hosts = accessService.filter(authentication, hostRepository.findAll(), Host::getProject);
        if (projectId != null) {
            hosts = hosts.stream().filter(h -> h.getProject() != null && projectId.equals(h.getProject().getId())).toList();
        }
        if (q != null && !q.isBlank()) {
            String query = q.trim().toLowerCase();
            hosts = hosts.stream().filter(h -> contains(h.getIp(), query) || contains(h.getHostname(), query)
                    || contains(h.getOs(), query) || contains(h.getDescription(), query)).toList();
        }
        if ("owned".equals(flag)) {
            hosts = hosts.stream().filter(Host::isOwnedFlag).toList();
        } else if ("important".equals(flag)) {
            hosts = hosts.stream().filter(Host::isImportantFlag).toList();
        }

        // Per-host counters for the table
        Map<Long, Integer> vulnCounts = new HashMap<>();
        Map<Long, String> topSeverity = new HashMap<>();
        for (vulnerability v : vulnerabilityRepository.findAll()) {
            if (v.getHost() == null) continue;
            Long hid = v.getHost().getId();
            vulnCounts.merge(hid, 1, Integer::sum);
            String current = topSeverity.get(hid);
            if (current == null || vulnerability.severityRank(v.getSeverity()) > vulnerability.severityRank(current)) {
                topSeverity.put(hid, v.getSeverity());
            }
        }
        Map<Long, Integer> serviceCounts = new HashMap<>();
        for (NetService s : serviceRepository.findAll()) {
            serviceCounts.merge(s.getHost().getId(), 1, Integer::sum);
        }

        hosts = hosts.stream()
                .sorted(Comparator.comparing((Host h) -> vulnCounts.getOrDefault(h.getId(), 0)).reversed()
                        .thenComparing(Host::getIp))
                .toList();

        model.addAttribute("hosts", hosts);
        model.addAttribute("vulnCounts", vulnCounts);
        model.addAttribute("topSeverity", topSeverity);
        model.addAttribute("serviceCounts", serviceCounts);
        model.addAttribute("projects", accessService.visibleProjects(authentication));
        model.addAttribute("selectedProjectId", projectId);
        model.addAttribute("selectedFlag", flag == null ? "" : flag);
        model.addAttribute("searchQuery", q == null ? "" : q);
        return "hosts";
    }

    @PostMapping("/user/hosts")
    public String createHost(@RequestParam String ip,
                             @RequestParam(required = false) String hostname,
                             @RequestParam(required = false) String os,
                             @RequestParam(required = false) String mac,
                             @RequestParam(required = false) String description,
                             @RequestParam(required = false) Long projectId,
                             @RequestParam(required = false) Boolean owned,
                             @RequestParam(required = false) Boolean important,
                             Authentication authentication,
                             RedirectAttributes redirectAttributes) {
        if (ip == null || ip.isBlank()) {
            redirectAttributes.addFlashAttribute("errorMessage", "IP address or hostname is required.");
            return "redirect:/user/hosts";
        }
        Project project = accessService.resolveProject(authentication, projectId);
        boolean exists = project != null
                ? hostRepository.findFirstByIpAndProjectId(ip.trim(), project.getId()).isPresent()
                : hostRepository.findFirstByIpAndProjectIsNull(ip.trim()).isPresent();
        if (exists) {
            redirectAttributes.addFlashAttribute("errorMessage", "Host " + ip.trim() + " already exists in this workspace.");
            return "redirect:/user/hosts";
        }

        Host host = new Host();
        host.setIp(ip.trim());
        host.setHostname(blankToNull(hostname));
        host.setOs(blankToNull(os));
        host.setMac(blankToNull(mac));
        host.setDescription(blankToNull(description));
        host.setProject(project);
        host.setOwned(Boolean.TRUE.equals(owned));
        host.setImportant(Boolean.TRUE.equals(important));
        hostRepository.save(host);
        activityService.log(authentication.getName(), "CREATE", "Host", host.getId(),
                "Added host " + host.getLabel(), project);
        redirectAttributes.addFlashAttribute("successMessage", "Host " + host.getIp() + " added.");
        return "redirect:/user/hosts/" + host.getId();
    }

    @GetMapping("/user/hosts/{id}")
    public String hostDetail(@PathVariable Long id, Authentication authentication, Model model) {
        Host host = hostRepository.findById(id).orElseThrow();
        accessService.requireAccess(authentication, host.getProject());

        List<vulnerability> vulns = vulnerabilityRepository.findByHostId(id).stream()
                .sorted(Comparator.comparingInt(vulnerability::getSeverityRank).reversed())
                .toList();
        List<NetService> services = serviceRepository.findByHostId(id).stream()
                .sorted(Comparator.comparing(NetService::getPort)).toList();
        Map<Long, Integer> serviceVulnCounts = new HashMap<>();
        for (vulnerability v : vulns) {
            if (v.getService() != null) serviceVulnCounts.merge(v.getService().getId(), 1, Integer::sum);
        }

        model.addAttribute("host", host);
        model.addAttribute("services", services);
        model.addAttribute("serviceVulnCounts", serviceVulnCounts);
        model.addAttribute("vulns", vulns);
        model.addAttribute("credentials", credentialRepository.findByHostId(id));
        model.addAttribute("history", activityLogRepository.findByObjectTypeAndObjectIdOrderByIdDesc("Host", id));
        model.addAttribute("projects", accessService.visibleProjects(authentication));
        model.addAttribute("severityCounts", severityCounts(vulns));
        return "host-detail";
    }

    @PostMapping("/user/hosts/{id}/edit")
    public String editHost(@PathVariable Long id,
                           @RequestParam String ip,
                           @RequestParam(required = false) String hostname,
                           @RequestParam(required = false) String os,
                           @RequestParam(required = false) String mac,
                           @RequestParam(required = false) String description,
                           @RequestParam(required = false) Long projectId,
                           @RequestParam(required = false) Boolean owned,
                           @RequestParam(required = false) Boolean important,
                           Authentication authentication,
                           RedirectAttributes redirectAttributes) {
        Host host = hostRepository.findById(id).orElseThrow();
        accessService.requireAccess(authentication, host.getProject());
        Project project = accessService.resolveProject(authentication, projectId);

        if (ip != null && !ip.isBlank()) host.setIp(ip.trim());
        host.setHostname(blankToNull(hostname));
        host.setOs(blankToNull(os));
        host.setMac(blankToNull(mac));
        host.setDescription(blankToNull(description));
        host.setOwned(Boolean.TRUE.equals(owned));
        host.setImportant(Boolean.TRUE.equals(important));

        // Moving a host to another workspace moves its findings too
        boolean moved = (project == null ? host.getProject() != null
                : host.getProject() == null || !project.getId().equals(host.getProject().getId()));
        host.setProject(project);
        hostRepository.save(host);
        if (moved) {
            for (vulnerability v : vulnerabilityRepository.findByHostId(id)) {
                v.setProject(project);
                vulnerabilityRepository.save(v);
            }
        }
        // Credentials always follow their host's workspace
        for (Credential c : credentialRepository.findByHostId(id)) {
            c.setProject(project);
            credentialRepository.save(c);
        }
        activityService.log(authentication.getName(), "UPDATE", "Host", id, "Edited host " + host.getLabel(), project);
        redirectAttributes.addFlashAttribute("successMessage", "Host updated.");
        return "redirect:/user/hosts/" + id;
    }

    @PostMapping("/admin/hosts/{id}/delete")
    public String deleteHost(@PathVariable Long id, Authentication authentication,
                             RedirectAttributes redirectAttributes) {
        Host host = hostRepository.findById(id).orElseThrow();
        String label = host.getLabel();
        Project project = host.getProject();
        inventoryService.deleteHost(host);
        activityService.log(authentication.getName(), "DELETE", "Host", id,
                "Deleted host " + label + " with its services and findings", project);
        redirectAttributes.addFlashAttribute("successMessage", "Host " + label + " deleted.");
        return "redirect:/user/hosts";
    }

    // ---------------------------------------------------------------- services

    @PostMapping("/user/hosts/{id}/services")
    public String addService(@PathVariable Long id,
                             @RequestParam Integer port,
                             @RequestParam(defaultValue = "tcp") String protocol,
                             @RequestParam(required = false) String name,
                             @RequestParam(defaultValue = "open") String status,
                             @RequestParam(required = false) String version,
                             @RequestParam(required = false) String description,
                             Authentication authentication,
                             RedirectAttributes redirectAttributes) {
        Host host = hostRepository.findById(id).orElseThrow();
        accessService.requireAccess(authentication, host.getProject());
        if (port == null || port < 0 || port > 65535) {
            redirectAttributes.addFlashAttribute("errorMessage", "Port must be between 0 and 65535.");
            return "redirect:/user/hosts/" + id;
        }
        if (serviceRepository.findFirstByHostIdAndPortAndProtocolIgnoreCase(id, port, protocol).isPresent()) {
            redirectAttributes.addFlashAttribute("errorMessage", "Service " + port + "/" + protocol + " already exists.");
            return "redirect:/user/hosts/" + id;
        }
        NetService s = new NetService();
        s.setHost(host);
        s.setPort(port);
        s.setProtocol(protocol.toLowerCase());
        s.setName(blankToNull(name));
        s.setStatus(status);
        s.setVersion(blankToNull(version));
        s.setDescription(blankToNull(description));
        serviceRepository.save(s);
        activityService.log(authentication.getName(), "CREATE", "Host", id,
                "Added service " + s.getLabel(), host.getProject());
        redirectAttributes.addFlashAttribute("successMessage", "Service " + s.getLabel() + " added.");
        return "redirect:/user/hosts/" + id;
    }

    @PostMapping("/user/services/{id}/edit")
    public String editService(@PathVariable Long id,
                              @RequestParam Integer port,
                              @RequestParam(defaultValue = "tcp") String protocol,
                              @RequestParam(required = false) String name,
                              @RequestParam(defaultValue = "open") String status,
                              @RequestParam(required = false) String version,
                              @RequestParam(required = false) String description,
                              Authentication authentication,
                              RedirectAttributes redirectAttributes) {
        NetService s = serviceRepository.findById(id).orElseThrow();
        accessService.requireAccess(authentication, s.getHost().getProject());
        s.setPort(port);
        s.setProtocol(protocol.toLowerCase());
        s.setName(blankToNull(name));
        s.setStatus(status);
        s.setVersion(blankToNull(version));
        s.setDescription(blankToNull(description));
        serviceRepository.save(s);
        activityService.log(authentication.getName(), "UPDATE", "Host", s.getHost().getId(),
                "Edited service " + s.getLabel(), s.getHost().getProject());
        redirectAttributes.addFlashAttribute("successMessage", "Service updated.");
        return "redirect:/user/hosts/" + s.getHost().getId();
    }

    @PostMapping("/admin/services/{id}/delete")
    public String deleteService(@PathVariable Long id,
                                @RequestParam(required = false) String returnTo,
                                Authentication authentication,
                                RedirectAttributes redirectAttributes) {
        NetService s = serviceRepository.findById(id).orElseThrow();
        Host host = s.getHost();
        String label = s.getLabel();
        inventoryService.deleteService(s);
        activityService.log(authentication.getName(), "DELETE", "Host", host.getId(),
                "Deleted service " + label, host.getProject());
        redirectAttributes.addFlashAttribute("successMessage", "Service " + label + " deleted.");
        return "services".equals(returnTo) ? "redirect:/user/services" : "redirect:/user/hosts/" + host.getId();
    }

    @GetMapping("/user/services")
    public String listServices(@RequestParam(required = false) Long projectId,
                               @RequestParam(required = false) String q,
                               @RequestParam(required = false) String status,
                               Authentication authentication, Model model) {
        List<NetService> services = accessService.filter(authentication, serviceRepository.findAll(),
                s -> s.getHost().getProject());
        if (projectId != null) {
            services = services.stream().filter(s -> s.getHost().getProject() != null
                    && projectId.equals(s.getHost().getProject().getId())).toList();
        }
        if (status != null && !status.isBlank()) {
            services = services.stream().filter(s -> status.equalsIgnoreCase(s.getStatus())).toList();
        }
        if (q != null && !q.isBlank()) {
            String query = q.trim().toLowerCase();
            services = services.stream().filter(s -> contains(s.getName(), query) || contains(s.getVersion(), query)
                    || String.valueOf(s.getPort()).equals(query) || contains(s.getHost().getIp(), query)
                    || contains(s.getHost().getHostname(), query)).toList();
        }
        services = services.stream()
                .sorted(Comparator.comparing((NetService s) -> s.getHost().getIp()).thenComparing(NetService::getPort))
                .toList();

        Map<Long, Integer> vulnCounts = new HashMap<>();
        for (vulnerability v : vulnerabilityRepository.findAll()) {
            if (v.getService() != null) vulnCounts.merge(v.getService().getId(), 1, Integer::sum);
        }

        // "Top services" summary: how many hosts expose each port
        Map<String, Integer> portSummary = new HashMap<>();
        for (NetService s : services) {
            portSummary.merge(s.getPort() + "/" + s.getProtocol() + (s.getName() == null ? "" : " " + s.getName()), 1, Integer::sum);
        }
        List<Map.Entry<String, Integer>> topPorts = portSummary.entrySet().stream()
                .sorted(Map.Entry.<String, Integer>comparingByValue().reversed()).limit(8).toList();

        model.addAttribute("services", services);
        model.addAttribute("vulnCounts", vulnCounts);
        model.addAttribute("topPorts", topPorts);
        model.addAttribute("projects", accessService.visibleProjects(authentication));
        model.addAttribute("selectedProjectId", projectId);
        model.addAttribute("selectedStatus", status == null ? "" : status);
        model.addAttribute("searchQuery", q == null ? "" : q);
        return "services";
    }

    // ---------------------------------------------------------------- helpers

    static Map<String, Long> severityCounts(List<vulnerability> vulns) {
        Map<String, Long> counts = new HashMap<>();
        for (String s : InventoryService.SEVERITIES) counts.put(s, 0L);
        for (vulnerability v : vulns) {
            counts.merge(InventoryService.normalizeSeverity(v.getSeverity()), 1L, Long::sum);
        }
        return counts;
    }

    private static boolean contains(String value, String query) {
        return value != null && value.toLowerCase().contains(query);
    }

    private static String blankToNull(String s) {
        return s == null || s.isBlank() ? null : s.trim();
    }
}
