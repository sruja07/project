package com.project.cyberpro;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.NoSuchElementException;

import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;

import com.project.cyberpro.entity.CommandRun;
import com.project.cyberpro.entity.Host;
import com.project.cyberpro.entity.NetService;
import com.project.cyberpro.entity.Project;
import com.project.cyberpro.entity.VulnTemplate;
import com.project.cyberpro.entity.vulnerability;
import com.project.cyberpro.importer.ImportService;

/**
 * JSON REST API modelled on Faraday's /_api/v3 (workspaces = projects).
 * Authenticate with HTTP Basic, e.g.  curl -u user@abc.com:user123 http://localhost:8081/api/v3/ws
 */
@RestController
@RequestMapping("/api/v3")
public class ApiController {

    private final ProjectRepository projectRepository;
    private final HostRepository hostRepository;
    private final NetServiceRepository serviceRepository;
    private final VulnerabilityRepository vulnerabilityRepository;
    private final VulnTemplateRepository templateRepository;
    private final CommandRunRepository commandRunRepository;
    private final AccessService accessService;
    private final ActivityService activityService;
    private final InventoryService inventoryService;
    private final ImportService importService;

    public ApiController(ProjectRepository projectRepository,
                         HostRepository hostRepository,
                         NetServiceRepository serviceRepository,
                         VulnerabilityRepository vulnerabilityRepository,
                         VulnTemplateRepository templateRepository,
                         CommandRunRepository commandRunRepository,
                         AccessService accessService,
                         ActivityService activityService,
                         InventoryService inventoryService,
                         ImportService importService) {
        this.projectRepository = projectRepository;
        this.hostRepository = hostRepository;
        this.serviceRepository = serviceRepository;
        this.vulnerabilityRepository = vulnerabilityRepository;
        this.templateRepository = templateRepository;
        this.commandRunRepository = commandRunRepository;
        this.accessService = accessService;
        this.activityService = activityService;
        this.inventoryService = inventoryService;
        this.importService = importService;
    }

    // ---------------------------------------------------------------- info

    @GetMapping("/info")
    public Map<String, Object> info(Authentication authentication) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("name", "CyberPro");
        m.put("version", "2.0");
        m.put("user", authentication.getName());
        m.put("roles", authentication.getAuthorities().stream().map(a -> a.getAuthority().replace("ROLE_", "")).toList());
        m.put("parsers", importService.getParsers().stream().map(p -> p.getId()).toList());
        return m;
    }

    // ---------------------------------------------------------------- workspaces

    @GetMapping("/ws")
    public List<Map<String, Object>> workspaces(Authentication authentication) {
        return accessService.visibleProjects(authentication).stream().map(this::projectJson).toList();
    }

    @GetMapping("/ws/{id}")
    public Map<String, Object> workspace(@PathVariable Long id, Authentication authentication) {
        Project p = project(id, authentication);
        Map<String, Object> m = projectJson(p);
        List<vulnerability> vulns = vulnerabilityRepository.findByProjectId(id);
        Map<String, Object> stats = new LinkedHashMap<>();
        stats.put("hosts", hostRepository.findByProjectId(id).size());
        stats.put("services", serviceRepository.findByHostProjectId(id).size());
        stats.put("vulns", vulns.size());
        stats.put("severity", AssetController.severityCounts(vulns));
        stats.put("confirmed", vulns.stream().filter(vulnerability::isConfirmedFlag).count());
        m.put("stats", stats);
        return m;
    }

    // ---------------------------------------------------------------- hosts & services

    @GetMapping("/ws/{id}/hosts")
    public List<Map<String, Object>> hosts(@PathVariable Long id, Authentication authentication) {
        project(id, authentication);
        return hostRepository.findByProjectId(id).stream().map(this::hostJson).toList();
    }

    @PostMapping("/ws/{id}/hosts")
    public ResponseEntity<Map<String, Object>> createHost(@PathVariable Long id, @RequestBody Map<String, Object> body,
                                                          Authentication authentication) {
        Project p = project(id, authentication);
        String ip = str(body.get("ip"));
        if (ip == null) {
            return ResponseEntity.badRequest().body(Map.of("error", "'ip' is required"));
        }
        Host host = inventoryService.findOrCreateHost(ip, str(body.get("hostname")), str(body.get("os")),
                str(body.get("mac")), p, null);
        if (str(body.get("description")) != null) {
            host.setDescription(str(body.get("description")));
            hostRepository.save(host);
        }
        activityService.log(authentication.getName(), "CREATE", "Host", host.getId(), "API: host " + ip, p);
        return ResponseEntity.status(HttpStatus.CREATED).body(hostJson(host));
    }

    @GetMapping("/ws/{id}/services")
    public List<Map<String, Object>> services(@PathVariable Long id, Authentication authentication) {
        project(id, authentication);
        return serviceRepository.findByHostProjectId(id).stream().map(this::serviceJson).toList();
    }

    // ---------------------------------------------------------------- vulnerabilities

    @GetMapping("/ws/{id}/vulns")
    public List<Map<String, Object>> vulns(@PathVariable Long id,
                                           @RequestParam(required = false) String severity,
                                           @RequestParam(required = false) String status,
                                           Authentication authentication) {
        project(id, authentication);
        return vulnerabilityRepository.findByProjectId(id).stream()
                .filter(v -> severity == null || severity.equalsIgnoreCase(v.getSeverity()))
                .filter(v -> status == null || status.equalsIgnoreCase(v.getStatus()))
                .sorted(Comparator.comparingInt(vulnerability::getSeverityRank).reversed())
                .map(this::vulnJson).toList();
    }

    @PostMapping("/ws/{id}/vulns")
    public ResponseEntity<Map<String, Object>> createVuln(@PathVariable Long id, @RequestBody Map<String, Object> body,
                                                          Authentication authentication) {
        Project p = project(id, authentication);
        String title = str(body.get("title")) != null ? str(body.get("title")) : str(body.get("name"));
        if (title == null) {
            return ResponseEntity.badRequest().body(Map.of("error", "'title' is required"));
        }
        vulnerability v = new vulnerability();
        v.setTitle(InventoryService.truncate(title, 255));
        v.setSeverity(InventoryService.normalizeSeverity(str(body.get("severity"))));
        v.setStatus(InventoryService.normalizeStatus(str(body.get("status"))));
        v.setDescription(InventoryService.truncate(str(body.get("description")), 2000));
        v.setResolution(InventoryService.truncate(str(body.get("resolution")), 4000));
        v.setCve(str(body.get("cve")));
        v.setCwe(str(body.get("cwe")));
        v.setTags(str(body.get("tags")));
        v.setEvidenceData(InventoryService.truncate(str(body.get("data")), 4000));
        if (body.get("cvss") != null) {
            try {
                v.setCvssScore(Double.parseDouble(String.valueOf(body.get("cvss"))));
            } catch (NumberFormatException ignored) {
            }
        }
        v.setProject(p);
        v.setToolName("api");
        v.setCreatedBy(authentication.getName());

        String ip = str(body.get("host"));
        if (ip != null) {
            Host host = inventoryService.findOrCreateHost(ip, null, null, null, p, null);
            v.setHost(host);
            Object port = body.get("port");
            if (port != null) {
                NetService s = inventoryService.findOrCreateService(host, Integer.parseInt(String.valueOf(port)),
                        str(body.get("protocol")), str(body.get("service")), "open", null, null);
                v.setService(s);
            }
            v.setAffectedAsset(v.getAssetLabel());
        } else {
            v.setAffectedAsset(str(body.get("asset")));
        }
        String path = str(body.get("path"));
        if (path != null || str(body.get("website")) != null) {
            v.setVulnType("VulnerabilityWeb");
            v.setPath(path);
            v.setWebsite(str(body.get("website")));
            v.setMethod(str(body.get("method")));
        } else {
            v.setVulnType("Vulnerability");
        }
        vulnerability saved = inventoryService.saveOrMerge(v, null);
        activityService.log(authentication.getName(), "CREATE", "Vulnerability", saved.getId(),
                "API: finding '" + saved.getTitle() + "'", p);
        return ResponseEntity.status(HttpStatus.CREATED).body(vulnJson(saved));
    }

    @GetMapping("/vulns/{vulnId}")
    public Map<String, Object> vuln(@PathVariable Long vulnId, Authentication authentication) {
        vulnerability v = vulnerabilityRepository.findById(vulnId).orElseThrow();
        accessService.requireAccess(authentication, v.getProject());
        Map<String, Object> m = vulnJson(v);
        m.put("resolution", v.getResolution());
        m.put("refs", v.getRefList());
        m.put("data", v.getEvidenceData());
        m.put("request", v.getRequest());
        m.put("response", v.getResponse());
        return m;
    }

    @PatchMapping("/vulns/{vulnId}")
    public Map<String, Object> updateVuln(@PathVariable Long vulnId, @RequestBody Map<String, Object> body,
                                          Authentication authentication) {
        vulnerability v = vulnerabilityRepository.findById(vulnId).orElseThrow();
        accessService.requireAccess(authentication, v.getProject());
        if (body.containsKey("status")) v.setStatus(InventoryService.normalizeStatus(str(body.get("status"))));
        if (body.containsKey("severity")) v.setSeverity(InventoryService.normalizeSeverity(str(body.get("severity"))));
        if (body.containsKey("confirmed")) v.setConfirmed(Boolean.parseBoolean(String.valueOf(body.get("confirmed"))));
        if (body.containsKey("tags")) v.setTags(str(body.get("tags")));
        if (body.containsKey("resolution")) v.setResolution(str(body.get("resolution")));
        vulnerabilityRepository.save(v);
        activityService.log(authentication.getName(), "UPDATE", "Vulnerability", vulnId,
                "API: updated " + body.keySet(), v.getProject());
        return vulnJson(v);
    }

    @DeleteMapping("/vulns/{vulnId}")
    public ResponseEntity<Void> deleteVuln(@PathVariable Long vulnId, Authentication authentication) {
        accessService.requireAdmin(authentication);
        vulnerability v = vulnerabilityRepository.findById(vulnId).orElseThrow();
        inventoryService.deleteVulnerability(vulnId);
        activityService.log(authentication.getName(), "DELETE", "Vulnerability", vulnId,
                "API: deleted '" + v.getTitle() + "'", v.getProject());
        return ResponseEntity.noContent().build();
    }

    // ---------------------------------------------------------------- report upload (used by CI pipelines)

    @PostMapping("/ws/{id}/upload_report")
    public ResponseEntity<Map<String, Object>> uploadReport(@PathVariable Long id,
                                                            @RequestParam("file") MultipartFile file,
                                                            @RequestParam(defaultValue = "auto") String parser,
                                                            Authentication authentication) throws IOException {
        Project p = project(id, authentication);
        CommandRun run = importService.importFile(file.getBytes(), file.getOriginalFilename(), parser, p,
                authentication.getName(), "api");
        return ResponseEntity.status("success".equals(run.getStatus()) ? HttpStatus.CREATED : HttpStatus.UNPROCESSABLE_ENTITY)
                .body(commandJson(run));
    }

    @GetMapping("/ws/{id}/commands")
    public List<Map<String, Object>> commands(@PathVariable Long id, Authentication authentication) {
        project(id, authentication);
        return commandRunRepository.findByProjectId(id).stream()
                .sorted(Comparator.comparing(CommandRun::getId).reversed()).map(this::commandJson).toList();
    }

    @GetMapping("/templates")
    public List<Map<String, Object>> templates() {
        List<Map<String, Object>> list = new ArrayList<>();
        for (VulnTemplate t : templateRepository.findAllByOrderByNameAsc()) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", t.getId());
            m.put("name", t.getName());
            m.put("severity", t.getSeverity());
            m.put("cwe", t.getCwe());
            m.put("description", t.getDescription());
            m.put("resolution", t.getResolution());
            list.add(m);
        }
        return list;
    }

    // ---------------------------------------------------------------- error handling (JSON instead of HTML)

    @ExceptionHandler(NoSuchElementException.class)
    public ResponseEntity<Map<String, Object>> notFound() {
        return ResponseEntity.status(HttpStatus.NOT_FOUND).body(Map.of("error", "Not found"));
    }

    @ExceptionHandler(AccessDeniedException.class)
    public ResponseEntity<Map<String, Object>> forbidden(AccessDeniedException ex) {
        return ResponseEntity.status(HttpStatus.FORBIDDEN).body(Map.of("error", ex.getMessage()));
    }

    @ExceptionHandler(NumberFormatException.class)
    public ResponseEntity<Map<String, Object>> badNumber(NumberFormatException ex) {
        return ResponseEntity.badRequest().body(Map.of("error", "Invalid number: " + ex.getMessage()));
    }

    // ---------------------------------------------------------------- JSON mappers (never expose entities directly)

    private Project project(Long id, Authentication authentication) {
        Project p = projectRepository.findById(id).orElseThrow();
        accessService.requireAccess(authentication, p);
        return p;
    }

    private Map<String, Object> projectJson(Project p) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", p.getId());
        m.put("name", p.getName());
        m.put("description", p.getDescription());
        m.put("customer", p.getCustomer());
        m.put("targetUrl", p.getTargetUrl());
        m.put("scope", p.getScope());
        m.put("active", p.isActiveFlag());
        m.put("startDate", p.getStartDate() == null ? null : p.getStartDate().toString());
        m.put("endDate", p.getEndDate() == null ? null : p.getEndDate().toString());
        m.put("users", p.getAssignedUsers().stream().map(u -> u.getUserName()).toList());
        return m;
    }

    private Map<String, Object> hostJson(Host h) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", h.getId());
        m.put("ip", h.getIp());
        m.put("hostname", h.getHostname());
        m.put("os", h.getOs());
        m.put("mac", h.getMac());
        m.put("owned", h.isOwnedFlag());
        m.put("description", h.getDescription());
        m.put("services", serviceRepository.countByHostId(h.getId()));
        m.put("vulns", vulnerabilityRepository.countByHostId(h.getId()));
        return m;
    }

    private Map<String, Object> serviceJson(NetService s) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", s.getId());
        m.put("host", s.getHost().getIp());
        m.put("port", s.getPort());
        m.put("protocol", s.getProtocol());
        m.put("name", s.getName());
        m.put("status", s.getStatus());
        m.put("version", s.getVersion());
        return m;
    }

    private Map<String, Object> vulnJson(vulnerability v) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", v.getId());
        m.put("title", v.getTitle());
        m.put("severity", v.getSeverity());
        m.put("status", v.getStatus());
        m.put("type", v.isWeb() ? "VulnerabilityWeb" : "Vulnerability");
        m.put("confirmed", v.isConfirmedFlag());
        m.put("host", v.getHost() == null ? null : v.getHost().getIp());
        m.put("service", v.getService() == null ? null : v.getService().getLabel());
        m.put("asset", v.getAssetLabel());
        m.put("path", v.getPath());
        m.put("cve", v.getCve());
        m.put("cwe", v.getCwe());
        m.put("cvss", v.getCvssScore());
        m.put("tags", v.getTagList());
        m.put("tool", v.getToolName());
        m.put("description", v.getDescription());
        m.put("workspace", v.getProject() == null ? null : v.getProject().getId());
        m.put("createdAt", v.getCreatedAt() == null ? null : v.getCreatedAt().toString());
        return m;
    }

    private Map<String, Object> commandJson(CommandRun r) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", r.getId());
        m.put("tool", r.getTool());
        m.put("command", r.getCommand());
        m.put("source", r.getImportSource());
        m.put("status", r.getStatus());
        m.put("message", r.getMessage());
        m.put("hostsCreated", r.getHostsCreated());
        m.put("servicesCreated", r.getServicesCreated());
        m.put("vulnsCreated", r.getVulnsCreated());
        m.put("user", r.getUsername());
        m.put("startedAt", r.getStartedAt() == null ? null : r.getStartedAt().toString());
        m.put("duration", r.getDurationLabel());
        return m;
    }

    private static String str(Object o) {
        if (o == null) return null;
        String s = String.valueOf(o).trim();
        return s.isEmpty() ? null : s;
    }
}
