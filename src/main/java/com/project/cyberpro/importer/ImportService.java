package com.project.cyberpro.importer;

import static com.project.cyberpro.InventoryService.truncate;

import java.nio.charset.StandardCharsets;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;

import org.springframework.stereotype.Service;
import org.springframework.transaction.support.TransactionTemplate;

import com.project.cyberpro.ActivityService;
import com.project.cyberpro.CommandRunRepository;
import com.project.cyberpro.InventoryService;
import com.project.cyberpro.entity.CommandRun;
import com.project.cyberpro.entity.Host;
import com.project.cyberpro.entity.NetService;
import com.project.cyberpro.entity.Project;
import com.project.cyberpro.entity.vulnerability;
import com.project.cyberpro.importer.ParsedReport.ParsedHost;
import com.project.cyberpro.importer.ParsedReport.ParsedService;
import com.project.cyberpro.importer.ParsedReport.ParsedVuln;

/**
 * Detects the report format, runs the right parser and stores the result
 * as hosts / services / findings inside the chosen workspace.
 */
@Service
public class ImportService {

    // Detection order: most specific signatures first, generic CSV last
    private static final List<String> PRIORITY =
            List.of("cyberpro", "nessus", "nmap", "burp", "zap", "nikto", "nuclei", "openvas", "csv");

    private final List<ReportParser> parsers;
    private final InventoryService inventoryService;
    private final CommandRunRepository commandRunRepository;
    private final ActivityService activityService;
    private final TransactionTemplate transactionTemplate;

    public ImportService(List<ReportParser> parsers,
                         InventoryService inventoryService,
                         CommandRunRepository commandRunRepository,
                         ActivityService activityService,
                         TransactionTemplate transactionTemplate) {
        this.parsers = new ArrayList<>(parsers);
        this.parsers.sort(Comparator.comparingInt(p -> {
            int i = PRIORITY.indexOf(p.getId());
            return i < 0 ? 99 : i;
        }));
        this.inventoryService = inventoryService;
        this.commandRunRepository = commandRunRepository;
        this.activityService = activityService;
        this.transactionTemplate = transactionTemplate;
    }

    public List<ReportParser> getParsers() {
        return parsers;
    }

    public ReportParser detect(String fileName, byte[] content) {
        String name = fileName == null ? "" : fileName.toLowerCase();
        int headLength = Math.min(content.length, 8192);
        String head = new String(content, 0, headLength, StandardCharsets.UTF_8);
        for (ReportParser parser : parsers) {
            if (parser.canParse(name, head)) {
                return parser;
            }
        }
        return null;
    }

    /**
     * Parse an uploaded file and persist it. Never throws for bad files:
     * the returned CommandRun carries status "error" and a message instead.
     */
    public CommandRun importFile(byte[] content, String fileName, String parserId,
                                 Project project, String username, String source) {
        LocalDateTime started = LocalDateTime.now();
        ReportParser parser = null;
        if (parserId != null && !parserId.isBlank() && !"auto".equals(parserId)) {
            parser = parsers.stream().filter(p -> p.getId().equals(parserId)).findFirst().orElse(null);
        }
        if (parser == null) {
            parser = detect(fileName, content);
        }
        if (parser == null) {
            return saveError("unknown", fileName, project, username, source, started,
                    "Unrecognised report format. Supported: Nmap, Nessus, OpenVAS, ZAP, Burp, Nuclei, Nikto, CSV, CyberPro JSON.");
        }

        ParsedReport report;
        try {
            report = parser.parse(content);
        } catch (Exception ex) {
            return saveError(parser.getId(), fileName, project, username, source, started,
                    "Could not parse file as " + parser.getName() + ": " + ex.getMessage());
        }
        String command = "import " + parser.getId() + " " + (fileName == null ? "" : fileName);
        return persist(report, project, username, source, command, fileName, started);
    }

    // Store a parsed report in one transaction and record the tool run
    public CommandRun persist(ParsedReport report, Project project, String username, String source,
                              String command, String fileName, LocalDateTime started) {
        InventoryService.Stats stats = new InventoryService.Stats();
        try {
            transactionTemplate.executeWithoutResult(tx -> store(report, project, username, stats));
        } catch (RuntimeException ex) {
            return saveError(report.tool, fileName, project, username, source, started,
                    "Import failed while saving: " + ex.getMessage());
        }

        CommandRun run = new CommandRun();
        run.setTool(report.tool);
        run.setCommand(truncate(command, 500));
        run.setImportSource(source);
        run.setFileName(truncate(fileName, 255));
        run.setUsername(username);
        run.setProject(project);
        run.setStartedAt(started);
        run.setFinishedAt(LocalDateTime.now());
        run.setHostsCreated(stats.hostsCreated);
        run.setServicesCreated(stats.servicesCreated);
        run.setVulnsCreated(stats.vulnsCreated);
        run.setStatus("success");
        run.setMessage(report.hosts.size() + " host(s) and " + report.vulnCount() + " finding(s) processed; "
                + stats.vulnsCreated + " new, " + stats.vulnsUpdated + " merged with existing findings.");
        run = commandRunRepository.save(run);

        activityService.log(username, "scan".equals(source) ? "SCAN" : "IMPORT", "Command", run.getId(),
                report.tool + ": " + run.getMessage(), project);
        return run;
    }

    private void store(ParsedReport report, Project project, String username, InventoryService.Stats stats) {
        for (ParsedHost ph : report.hosts) {
            if (ph.ip == null || ph.ip.isBlank()) continue;
            Host host = inventoryService.findOrCreateHost(ph.ip, ph.hostname, ph.os, ph.mac, project, stats);
            for (ParsedVuln pv : ph.vulns) {
                inventoryService.saveOrMerge(toEntity(pv, host, null, project, report.tool, username), stats);
            }
            for (ParsedService ps : ph.services) {
                NetService service = inventoryService.findOrCreateService(host, ps.port, ps.protocol,
                        ps.name, ps.status, ps.version, stats);
                for (ParsedVuln pv : ps.vulns) {
                    inventoryService.saveOrMerge(toEntity(pv, host, service, project, report.tool, username), stats);
                }
            }
        }
        for (ParsedVuln pv : report.orphanVulns) {
            inventoryService.saveOrMerge(toEntity(pv, null, null, project, report.tool, username), stats);
        }
    }

    private vulnerability toEntity(ParsedVuln pv, Host host, NetService service, Project project,
                                   String tool, String username) {
        vulnerability v = new vulnerability();
        v.setTitle(truncate(pv.title == null || pv.title.isBlank() ? "Untitled finding" : pv.title.trim(), 255));
        String severity = pv.severity != null
                ? InventoryService.normalizeSeverity(pv.severity)
                : InventoryService.severityFromCvss(pv.cvssScore);
        v.setSeverity(severity == null ? "Informational" : severity);
        v.setStatus(InventoryService.normalizeStatus(pv.status));
        v.setDescription(truncate(pv.description, 2000));
        v.setResolution(truncate(pv.resolution, 4000));
        v.setCve(truncate(pv.cve, 255));
        v.setCwe(truncate(pv.cwe, 255));
        v.setCvssScore(pv.cvssScore);
        v.setCvssVector(truncate(pv.cvssVector, 255));
        v.setRefs(pv.refs.isEmpty() ? null : truncate(String.join("\n", pv.refs), 2000));
        v.setEvidenceData(truncate(pv.data, 4000));
        v.setExternalId(truncate(pv.externalId, 255));
        v.setTags(truncate(pv.tags, 500));
        v.setConfirmed(pv.confirmed);
        v.setHost(host);
        v.setService(service);
        v.setProject(project);
        v.setToolName(tool);
        v.setCreatedBy(username);

        if (pv.web) {
            v.setVulnType("VulnerabilityWeb");
            v.setWebsite(truncate(pv.website, 255));
            v.setPath(truncate(pv.path, 1000));
            v.setMethod(truncate(pv.method, 255));
            v.setParams(truncate(pv.params, 1000));
            v.setRequest(pv.request);
            v.setResponse(pv.response);
            v.setStatusCode(pv.statusCode);
        } else {
            v.setVulnType("Vulnerability");
        }

        // Keep the legacy free-text asset column filled so older views still show a target
        if (host != null) {
            String asset = host.getIp() + (service != null ? ":" + service.getPort() : "");
            if (pv.web && pv.path != null) asset += pv.path.startsWith("/") ? pv.path : "/" + pv.path;
            v.setAffectedAsset(truncate(asset, 255));
        } else {
            v.setAffectedAsset(truncate(pv.asset, 255));
        }
        return v;
    }

    private CommandRun saveError(String tool, String fileName, Project project, String username,
                                 String source, LocalDateTime started, String message) {
        CommandRun run = new CommandRun();
        run.setTool(tool);
        run.setCommand(truncate("import " + tool + " " + (fileName == null ? "" : fileName), 500));
        run.setImportSource(source);
        run.setFileName(truncate(fileName, 255));
        run.setUsername(username);
        run.setProject(project);
        run.setStartedAt(started);
        run.setFinishedAt(LocalDateTime.now());
        run.setStatus("error");
        run.setMessage(truncate(message, 1000));
        return commandRunRepository.save(run);
    }
}
