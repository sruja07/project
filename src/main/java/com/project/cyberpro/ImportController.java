package com.project.cyberpro;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;

import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.multipart.MultipartFile;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;

import com.project.cyberpro.entity.CommandRun;
import com.project.cyberpro.entity.Project;
import com.project.cyberpro.importer.ImportService;

/**
 * Upload scanner reports (Faraday "Upload Report"): Nmap, Nessus, OpenVAS, ZAP, Burp, Nuclei, Nikto, CSV.
 */
@Controller
public class ImportController {

    private static final long MAX_REPORT_BYTES = 25L * 1024 * 1024;

    private final ImportService importService;
    private final CommandRunRepository commandRunRepository;
    private final AccessService accessService;

    public ImportController(ImportService importService,
                            CommandRunRepository commandRunRepository,
                            AccessService accessService) {
        this.importService = importService;
        this.commandRunRepository = commandRunRepository;
        this.accessService = accessService;
    }

    @GetMapping("/user/import")
    public String showImport(Authentication authentication, Model model) {
        List<CommandRun> runs = accessService.filter(authentication,
                commandRunRepository.findTop100ByOrderByIdDesc(), CommandRun::getProject);
        model.addAttribute("parsers", importService.getParsers());
        model.addAttribute("projects", accessService.visibleProjects(authentication));
        model.addAttribute("runs", runs);
        return "import";
    }

    @PostMapping("/user/import")
    public String upload(@RequestParam("files") List<MultipartFile> files,
                         @RequestParam(required = false) Long projectId,
                         @RequestParam(defaultValue = "auto") String parser,
                         Authentication authentication,
                         RedirectAttributes redirectAttributes) throws IOException {
        Project project = accessService.resolveProject(authentication, projectId);
        List<CommandRun> results = new ArrayList<>();
        for (MultipartFile file : files) {
            if (file == null || file.isEmpty()) continue;
            if (file.getSize() > MAX_REPORT_BYTES) {
                redirectAttributes.addFlashAttribute("errorMessage", file.getOriginalFilename() + " is larger than 25 MB.");
                continue;
            }
            results.add(importService.importFile(file.getBytes(), file.getOriginalFilename(), parser,
                    project, authentication.getName(), "report"));
        }
        if (results.isEmpty()) {
            redirectAttributes.addFlashAttribute("errorMessage", "Choose at least one report file to upload.");
            return "redirect:/user/import";
        }
        long ok = results.stream().filter(r -> "success".equals(r.getStatus())).count();
        int vulns = results.stream().mapToInt(r -> r.getVulnsCreated() == null ? 0 : r.getVulnsCreated()).sum();
        int hosts = results.stream().mapToInt(r -> r.getHostsCreated() == null ? 0 : r.getHostsCreated()).sum();
        if (ok > 0) {
            redirectAttributes.addFlashAttribute("successMessage", ok + " of " + results.size()
                    + " report(s) imported: " + hosts + " new host(s), " + vulns + " new finding(s).");
        }
        if (ok < results.size()) {
            redirectAttributes.addFlashAttribute("errorMessage", (results.size() - ok)
                    + " file(s) failed. See the import history below for details.");
        }
        redirectAttributes.addFlashAttribute("importResults", results);
        return "redirect:/user/import";
    }
}
