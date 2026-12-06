package com.project.cyberpro;

import java.util.List;
import java.util.Objects;

import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import com.project.cyberpro.entity.Credential;
import com.project.cyberpro.entity.Host;
import com.project.cyberpro.entity.NetService;
import com.project.cyberpro.entity.Project;
import com.project.cyberpro.entity.vulnerability;

/**
 * Asset inventory logic shared by the UI, report importers, live scanner and REST API:
 *  - find-or-create hosts and services (de-duplication like Faraday)
 *  - merge re-discovered vulnerabilities instead of duplicating them
 *  - cascade deletes so foreign keys never block a delete
 */
@Service
public class InventoryService {

    public static final List<String> SEVERITIES =
            List.of("Critical", "High", "Medium", "Low", "Informational");

    public static final List<String> STATUSES =
            List.of("Open", "In Progress", "Re-opened", "Risk Accepted", "Resolved", "Closed");

    private final HostRepository hostRepository;
    private final NetServiceRepository serviceRepository;
    private final VulnerabilityRepository vulnerabilityRepository;
    private final CredentialRepository credentialRepository;
    private final VulnCommentRepository commentRepository;
    private final EvidenceRepository evidenceRepository;
    private final ActivityLogRepository activityLogRepository;
    private final CommandRunRepository commandRunRepository;
    private final ProjectRepository projectRepository;

    public InventoryService(HostRepository hostRepository,
                            NetServiceRepository serviceRepository,
                            VulnerabilityRepository vulnerabilityRepository,
                            CredentialRepository credentialRepository,
                            VulnCommentRepository commentRepository,
                            EvidenceRepository evidenceRepository,
                            ActivityLogRepository activityLogRepository,
                            CommandRunRepository commandRunRepository,
                            ProjectRepository projectRepository) {
        this.hostRepository = hostRepository;
        this.serviceRepository = serviceRepository;
        this.vulnerabilityRepository = vulnerabilityRepository;
        this.credentialRepository = credentialRepository;
        this.commentRepository = commentRepository;
        this.evidenceRepository = evidenceRepository;
        this.activityLogRepository = activityLogRepository;
        this.commandRunRepository = commandRunRepository;
        this.projectRepository = projectRepository;
    }

    // Counters reported back after an import or scan
    public static class Stats {
        public int hostsCreated;
        public int servicesCreated;
        public int vulnsCreated;
        public int vulnsUpdated;
    }

    // ---------- Normalisation helpers ----------

    public static String normalizeSeverity(String raw) {
        if (raw == null) return "Informational";
        String s = raw.trim().toLowerCase();
        if (s.startsWith("crit") || s.equals("4") || s.equals("urgent")) return "Critical";
        if (s.startsWith("high") || s.equals("3") || s.equals("serious")) return "High";
        if (s.startsWith("med") || s.equals("2") || s.equals("moderate")) return "Medium";
        if (s.startsWith("low") || s.equals("1") || s.equals("minimal")) return "Low";
        return "Informational";
    }

    // Map a CVSS base score to a severity bucket (CVSS v3 qualitative scale)
    public static String severityFromCvss(Double score) {
        if (score == null) return null;
        if (score >= 9.0) return "Critical";
        if (score >= 7.0) return "High";
        if (score >= 4.0) return "Medium";
        if (score > 0.0) return "Low";
        return "Informational";
    }

    public static String normalizeStatus(String raw) {
        if (raw == null || raw.isBlank()) return "Open";
        for (String s : STATUSES) {
            if (s.equalsIgnoreCase(raw.trim())) return s;
        }
        String s = raw.trim().toLowerCase().replace('_', '-');
        if (s.startsWith("re-open") || s.equals("reopened")) return "Re-opened";
        if (s.contains("risk")) return "Risk Accepted";
        if (s.contains("progress")) return "In Progress";
        if (s.equals("fixed") || s.equals("remediated")) return "Resolved";
        if (s.equals("closed")) return "Closed";
        return "Open";
    }

    public static String truncate(String value, int max) {
        if (value == null) return null;
        return value.length() > max ? value.substring(0, max - 3) + "..." : value;
    }

    // ---------- Find-or-create ----------

    @Transactional
    public Host findOrCreateHost(String ip, String hostname, String os, String mac,
                                 Project project, Stats stats) {
        String cleanIp = truncate(ip.trim(), 255);
        Host host = (project != null)
                ? hostRepository.findFirstByIpAndProjectId(cleanIp, project.getId()).orElse(null)
                : hostRepository.findFirstByIpAndProjectIsNull(cleanIp).orElse(null);

        if (host == null) {
            host = new Host();
            host.setIp(cleanIp);
            host.setProject(project);
            if (stats != null) stats.hostsCreated++;
        }
        // Fill in details discovered later without overwriting analyst edits
        if (isBlank(host.getHostname()) && !isBlank(hostname)) host.setHostname(truncate(hostname, 255));
        if (isBlank(host.getOs()) && !isBlank(os)) host.setOs(truncate(os, 255));
        if (isBlank(host.getMac()) && !isBlank(mac)) host.setMac(truncate(mac, 255));
        return hostRepository.save(host);
    }

    @Transactional
    public NetService findOrCreateService(Host host, int port, String protocol, String name,
                                          String status, String version, Stats stats) {
        String proto = isBlank(protocol) ? "tcp" : protocol.trim().toLowerCase();
        NetService service = serviceRepository
                .findFirstByHostIdAndPortAndProtocolIgnoreCase(host.getId(), port, proto)
                .orElse(null);
        if (service == null) {
            service = new NetService();
            service.setHost(host);
            service.setPort(port);
            service.setProtocol(proto);
            service.setStatus(isBlank(status) ? "open" : status.toLowerCase());
            if (stats != null) stats.servicesCreated++;
        } else if (!isBlank(status)) {
            service.setStatus(status.toLowerCase());
        }
        if (isBlank(service.getName()) && !isBlank(name)) service.setName(truncate(name, 255));
        if (isBlank(service.getVersion()) && !isBlank(version)) service.setVersion(truncate(version, 255));
        return serviceRepository.save(service);
    }

    /**
     * Save a finding, merging with an existing one that has the same title on the same
     * host/service/path. A closed finding that shows up again is marked "Re-opened".
     */
    @Transactional
    public vulnerability saveOrMerge(vulnerability incoming, Stats stats) {
        vulnerability existing = findDuplicate(incoming);
        if (existing == null) {
            vulnerability saved = vulnerabilityRepository.save(incoming);
            if (stats != null) stats.vulnsCreated++;
            return saved;
        }

        if ("Resolved".equals(existing.getStatus()) || "Closed".equals(existing.getStatus())) {
            existing.setStatus("Re-opened");
        }
        if (isBlank(existing.getDescription())) existing.setDescription(incoming.getDescription());
        if (isBlank(existing.getResolution())) existing.setResolution(incoming.getResolution());
        if (isBlank(existing.getCve())) existing.setCve(incoming.getCve());
        if (isBlank(existing.getCwe())) existing.setCwe(incoming.getCwe());
        if (existing.getCvssScore() == null) existing.setCvssScore(incoming.getCvssScore());
        if (isBlank(existing.getCvssVector())) existing.setCvssVector(incoming.getCvssVector());
        if (isBlank(existing.getRefs())) existing.setRefs(incoming.getRefs());
        if (!isBlank(incoming.getEvidenceData())) existing.setEvidenceData(incoming.getEvidenceData());
        if (isBlank(existing.getRequest())) existing.setRequest(incoming.getRequest());
        if (isBlank(existing.getResponse())) existing.setResponse(incoming.getResponse());
        if (stats != null) stats.vulnsUpdated++;
        return vulnerabilityRepository.save(existing);
    }

    private vulnerability findDuplicate(vulnerability v) {
        List<vulnerability> candidates;
        if (v.getHost() != null && v.getHost().getId() != null) {
            candidates = vulnerabilityRepository.findByHostId(v.getHost().getId());
        } else if (v.getProject() != null) {
            candidates = vulnerabilityRepository.findByProjectId(v.getProject().getId());
        } else {
            // Shared finding with only a free-text asset
            candidates = vulnerabilityRepository.findByProjectIsNullAndHostIsNull();
        }
        for (vulnerability c : candidates) {
            boolean sameTitle = c.getTitle() != null && c.getTitle().equalsIgnoreCase(v.getTitle());
            boolean sameService = Objects.equals(
                    c.getService() == null ? null : c.getService().getId(),
                    v.getService() == null ? null : v.getService().getId());
            boolean samePath = Objects.equals(emptyToNull(c.getPath()), emptyToNull(v.getPath()));
            boolean sameAsset = v.getHost() != null
                    || Objects.equals(emptyToNull(c.getAffectedAsset()), emptyToNull(v.getAffectedAsset()));
            if (sameTitle && sameService && samePath && sameAsset) {
                return c;
            }
        }
        return null;
    }

    // ---------- Cascade deletes ----------

    @Transactional
    public void deleteVulnerability(Long vulnId) {
        commentRepository.deleteByVulnerabilityId(vulnId);
        evidenceRepository.deleteByVulnerabilityId(vulnId);
        vulnerabilityRepository.deleteById(vulnId);
    }

    @Transactional
    public void deleteService(NetService service) {
        for (vulnerability v : vulnerabilityRepository.findByServiceId(service.getId())) {
            deleteVulnerability(v.getId());
        }
        for (Credential c : credentialRepository.findByServiceId(service.getId())) {
            c.setService(null);
            credentialRepository.save(c);
        }
        serviceRepository.delete(service);
    }

    @Transactional
    public void deleteHost(Host host) {
        for (vulnerability v : vulnerabilityRepository.findByHostId(host.getId())) {
            deleteVulnerability(v.getId());
        }
        credentialRepository.deleteAll(credentialRepository.findByHostId(host.getId()));
        for (NetService s : serviceRepository.findByHostId(host.getId())) {
            deleteService(s);
        }
        hostRepository.delete(host);
    }

    // Deletes a workspace and everything inside it
    @Transactional
    public void deleteProject(Project project) {
        Long id = project.getId();
        for (vulnerability v : vulnerabilityRepository.findByProjectId(id)) {
            deleteVulnerability(v.getId());
        }
        credentialRepository.deleteAll(credentialRepository.findByProjectId(id));
        for (Host h : hostRepository.findByProjectId(id)) {
            deleteHost(h);
        }
        activityLogRepository.findByProjectId(id).forEach(a -> {
            a.setProject(null);
            activityLogRepository.save(a);
        });
        commandRunRepository.findByProjectId(id).forEach(c -> {
            c.setProject(null);
            commandRunRepository.save(c);
        });
        project.getAssignedUsers().clear();
        projectRepository.save(project);
        projectRepository.delete(project);
    }

    private static boolean isBlank(String s) {
        return s == null || s.isBlank();
    }

    private static String emptyToNull(String s) {
        return isBlank(s) ? null : s.trim();
    }
}
