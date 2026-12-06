package com.project.cyberpro;

import java.time.LocalDate;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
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

import com.project.cyberpro.entity.Host;
import com.project.cyberpro.entity.NetService;
import com.project.cyberpro.entity.Project;
import com.project.cyberpro.entity.User;
import com.project.cyberpro.entity.vulnerability;

/**
 * Projects act as Faraday "Workspaces": every host, service, finding and credential belongs to one.
 */
@Controller
public class ProjectController {

    private final ProjectRepository projectRepository;
    private final UserRepository userRepository;
    private final VulnerabilityRepository vulnerabilityRepository;
    private final HostRepository hostRepository;
    private final NetServiceRepository serviceRepository;
    private final CredentialRepository credentialRepository;
    private final ActivityLogRepository activityLogRepository;
    private final CommandRunRepository commandRunRepository;
    private final AccessService accessService;
    private final ActivityService activityService;
    private final InventoryService inventoryService;

    public ProjectController(ProjectRepository projectRepository,
                             UserRepository userRepository,
                             VulnerabilityRepository vulnerabilityRepository,
                             HostRepository hostRepository,
                             NetServiceRepository serviceRepository,
                             CredentialRepository credentialRepository,
                             ActivityLogRepository activityLogRepository,
                             CommandRunRepository commandRunRepository,
                             AccessService accessService,
                             ActivityService activityService,
                             InventoryService inventoryService) {
        this.projectRepository = projectRepository;
        this.userRepository = userRepository;
        this.vulnerabilityRepository = vulnerabilityRepository;
        this.hostRepository = hostRepository;
        this.serviceRepository = serviceRepository;
        this.credentialRepository = credentialRepository;
        this.activityLogRepository = activityLogRepository;
        this.commandRunRepository = commandRunRepository;
        this.accessService = accessService;
        this.activityService = activityService;
        this.inventoryService = inventoryService;
    }

    // Admin view: all projects + user assignment controls
    @GetMapping("/admin/projects")
    public String adminProjects(Model model) {
        List<Project> projects = projectRepository.findAll();
        model.addAttribute("projects", projects);
        model.addAttribute("allUsers", userRepository.findAll());
        addProjectCounters(model, projects);
        return "projects";
    }

    // User view: admins see all projects; normal users see only assigned projects
    @GetMapping("/user/projects")
    public String userProjects(Authentication authentication, Model model) {
        List<Project> projects = accessService.visibleProjects(authentication);
        model.addAttribute("projects", projects);
        if (accessService.isAdmin(authentication)) {
            model.addAttribute("allUsers", userRepository.findAll());
        }
        addProjectCounters(model, projects);
        return "projects";
    }

    // Workspace dashboard: stats, top hosts, latest findings and activity for one project
    @GetMapping("/user/projects/{id}")
    public String projectDetail(@PathVariable Long id, Authentication authentication, Model model) {
        Project project = projectRepository.findById(id).orElseThrow();
        accessService.requireAccess(authentication, project);

        List<vulnerability> vulns = vulnerabilityRepository.findByProjectId(id);
        List<Host> hosts = hostRepository.findByProjectId(id);
        List<NetService> services = serviceRepository.findByHostProjectId(id);

        Map<String, Long> statusCounts = new HashMap<>();
        for (String s : InventoryService.STATUSES) statusCounts.put(s, 0L);
        for (vulnerability v : vulns) statusCounts.merge(InventoryService.normalizeStatus(v.getStatus()), 1L, Long::sum);

        Map<Long, Integer> hostVulnCounts = new HashMap<>();
        for (vulnerability v : vulns) {
            if (v.getHost() != null) hostVulnCounts.merge(v.getHost().getId(), 1, Integer::sum);
        }
        List<Host> topHosts = hosts.stream()
                .sorted(Comparator.comparing((Host h) -> hostVulnCounts.getOrDefault(h.getId(), 0)).reversed())
                .limit(8).toList();

        long confirmed = vulns.stream().filter(vulnerability::isConfirmedFlag).count();
        long open = vulns.stream().filter(v -> !"Resolved".equals(v.getStatus()) && !"Closed".equals(v.getStatus())).count();

        model.addAttribute("project", project);
        model.addAttribute("vulnCount", vulns.size());
        model.addAttribute("openCount", open);
        model.addAttribute("confirmedCount", confirmed);
        model.addAttribute("hostCount", hosts.size());
        model.addAttribute("serviceCount", services.size());
        model.addAttribute("credentialCount", credentialRepository.findByProjectId(id).size());
        model.addAttribute("severityCounts", AssetController.severityCounts(vulns));
        model.addAttribute("statusCounts", statusCounts);
        model.addAttribute("statuses", InventoryService.STATUSES);
        model.addAttribute("topHosts", topHosts);
        model.addAttribute("hostVulnCounts", hostVulnCounts);
        model.addAttribute("recentVulns", vulns.stream()
                .sorted(Comparator.comparingInt(vulnerability::getSeverityRank).reversed()
                        .thenComparing(vulnerability::getId, Comparator.reverseOrder()))
                .limit(10).toList());
        model.addAttribute("activity", activityLogRepository.findTop200ByProjectIdOrderByIdDesc(id).stream().limit(12).toList());
        model.addAttribute("runs", commandRunRepository.findByProjectId(id).stream()
                .sorted(Comparator.comparing(r -> -r.getId())).limit(8).toList());
        model.addAttribute("scopeLines", project.getScope() == null ? List.of()
                : List.of(project.getScope().split("[\\r\\n]+")));
        model.addAttribute("allUsers", accessService.isAdmin(authentication) ? userRepository.findAll() : List.of());
        return "project-detail";
    }

    // Admin creates a new project and optionally assigns users
    @PostMapping("/admin/projects")
    public String createProject(@RequestParam String name,
                                @RequestParam(required = false) String description,
                                @RequestParam(required = false) String targetUrl,
                                @RequestParam(required = false) String customer,
                                @RequestParam(required = false) String scope,
                                @RequestParam(required = false) String startDate,
                                @RequestParam(required = false) String endDate,
                                @RequestParam(required = false) List<Integer> userIds,
                                Authentication authentication,
                                RedirectAttributes redirectAttributes) {
        if (name == null || name.isBlank()) {
            redirectAttributes.addFlashAttribute("errorMessage", "Project name is required.");
            return "redirect:/admin/projects";
        }

        Project project = new Project();
        project.setName(name.trim());
        project.setDescription(description);
        project.setTargetUrl(targetUrl);
        project.setCustomer(blankToNull(customer));
        project.setScope(blankToNull(scope));
        project.setStartDate(parseDate(startDate));
        project.setEndDate(parseDate(endDate));
        project.setActive(true);

        if (userIds != null && !userIds.isEmpty()) {
            List<User> selectedUsers = userRepository.findAllById(userIds);
            project.setAssignedUsers(new HashSet<>(selectedUsers));
        }

        projectRepository.save(project);
        activityService.log(authentication.getName(), "CREATE", "Project", project.getId(),
                "Created workspace '" + project.getName() + "'", project);
        redirectAttributes.addFlashAttribute("successMessage", "Project created successfully.");
        return "redirect:/admin/projects";
    }

    // Admin updates which users are assigned to an existing project
    @PostMapping("/admin/projects/{id}/assign")
    public String assignUsers(@PathVariable Long id,
                              @RequestParam(required = false) List<Integer> userIds,
                              @RequestParam(required = false) String returnTo,
                              Authentication authentication,
                              RedirectAttributes redirectAttributes) {
        Project project = projectRepository.findById(id).orElseThrow();
        if (userIds == null || userIds.isEmpty()) {
            project.setAssignedUsers(new HashSet<>());
        } else {
            project.setAssignedUsers(new HashSet<>(userRepository.findAllById(userIds)));
        }
        projectRepository.save(project);
        activityService.log(authentication.getName(), "UPDATE", "Project", id,
                "Updated team: " + project.getAssignedUsers().size() + " user(s) assigned", project);
        redirectAttributes.addFlashAttribute("successMessage", "Project assignments updated.");
        return "detail".equals(returnTo) ? "redirect:/user/projects/" + id : "redirect:/admin/projects";
    }

    @PostMapping("/admin/projects/{id}/edit")
    public String editProject(@PathVariable Long id,
                              @RequestParam String name,
                              @RequestParam(required = false) String description,
                              @RequestParam(required = false) String targetUrl,
                              @RequestParam(required = false) String customer,
                              @RequestParam(required = false) String scope,
                              @RequestParam(required = false) String startDate,
                              @RequestParam(required = false) String endDate,
                              Authentication authentication,
                              RedirectAttributes redirectAttributes) {
        Project project = projectRepository.findById(id).orElseThrow();
        if (name != null && !name.isBlank()) project.setName(name.trim());
        project.setDescription(description);
        project.setTargetUrl(targetUrl);
        project.setCustomer(blankToNull(customer));
        project.setScope(blankToNull(scope));
        project.setStartDate(parseDate(startDate));
        project.setEndDate(parseDate(endDate));
        projectRepository.save(project);
        activityService.log(authentication.getName(), "UPDATE", "Project", id, "Edited workspace details", project);
        redirectAttributes.addFlashAttribute("successMessage", "Workspace updated.");
        return "redirect:/user/projects/" + id;
    }

    // Archive / re-activate a workspace
    @PostMapping("/admin/projects/{id}/toggle")
    public String toggleProject(@PathVariable Long id, Authentication authentication,
                                RedirectAttributes redirectAttributes) {
        Project project = projectRepository.findById(id).orElseThrow();
        project.setActive(!project.isActiveFlag());
        projectRepository.save(project);
        activityService.log(authentication.getName(), "UPDATE", "Project", id,
                project.isActiveFlag() ? "Workspace re-activated" : "Workspace archived", project);
        redirectAttributes.addFlashAttribute("successMessage",
                project.isActiveFlag() ? "Workspace re-activated." : "Workspace archived.");
        return "redirect:/admin/projects";
    }

    @PostMapping("/admin/projects/{id}/delete")
    public String deleteProject(@PathVariable Long id, Authentication authentication,
                                RedirectAttributes redirectAttributes) {
        Project project = projectRepository.findById(id).orElseThrow();
        String name = project.getName();
        inventoryService.deleteProject(project);
        activityService.log(authentication.getName(), "DELETE", "Project", id,
                "Deleted workspace '" + name + "' and all of its data", null);
        redirectAttributes.addFlashAttribute("successMessage", "Workspace '" + name + "' deleted.");
        return "redirect:/admin/projects";
    }

    // Counts shown in the projects table
    private void addProjectCounters(Model model, List<Project> projects) {
        Map<Long, Integer> vulnCounts = new HashMap<>();
        Map<Long, Integer> criticalCounts = new HashMap<>();
        for (vulnerability v : vulnerabilityRepository.findAll()) {
            if (v.getProject() == null) continue;
            vulnCounts.merge(v.getProject().getId(), 1, Integer::sum);
            if (v.getSeverityRank() >= 4) criticalCounts.merge(v.getProject().getId(), 1, Integer::sum);
        }
        Map<Long, Integer> hostCounts = new HashMap<>();
        for (Host h : hostRepository.findAll()) {
            if (h.getProject() != null) hostCounts.merge(h.getProject().getId(), 1, Integer::sum);
        }
        model.addAttribute("vulnCounts", vulnCounts);
        model.addAttribute("criticalCounts", criticalCounts);
        model.addAttribute("hostCounts", hostCounts);
    }

    private static LocalDate parseDate(String value) {
        if (value == null || value.isBlank()) return null;
        try {
            return LocalDate.parse(value.trim());
        } catch (Exception e) {
            return null;
        }
    }

    private static String blankToNull(String s) {
        return s == null || s.isBlank() ? null : s.trim();
    }
}
