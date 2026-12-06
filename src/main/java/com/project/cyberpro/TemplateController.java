package com.project.cyberpro;

import java.io.IOException;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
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
import org.springframework.web.multipart.MultipartFile;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;

import com.project.cyberpro.entity.VulnTemplate;
import com.project.cyberpro.importer.CsvReportParser;

import jakarta.servlet.http.HttpServletResponse;

/**
 * Knowledge Base of vulnerability templates (Faraday "Vulnerability Templates").
 */
@Controller
public class TemplateController {

    private final VulnTemplateRepository templateRepository;
    private final ActivityService activityService;

    public TemplateController(VulnTemplateRepository templateRepository, ActivityService activityService) {
        this.templateRepository = templateRepository;
        this.activityService = activityService;
    }

    @GetMapping("/user/templates")
    public String list(@RequestParam(required = false) String q,
                       @RequestParam(required = false) String severity,
                       Model model) {
        List<VulnTemplate> templates = templateRepository.findAllByOrderByNameAsc();
        if (q != null && !q.isBlank()) {
            String query = q.trim().toLowerCase();
            templates = templates.stream().filter(t -> contains(t.getName(), query)
                    || contains(t.getDescription(), query) || contains(t.getCwe(), query)).toList();
        }
        if (severity != null && !severity.isBlank()) {
            templates = templates.stream().filter(t -> severity.equalsIgnoreCase(t.getSeverity())).toList();
        }
        model.addAttribute("templates", templates);
        model.addAttribute("severities", InventoryService.SEVERITIES);
        model.addAttribute("searchQuery", q == null ? "" : q);
        model.addAttribute("selectedSeverity", severity == null ? "" : severity);
        return "templates";
    }

    @PostMapping("/user/templates")
    public String create(@RequestParam String name,
                         @RequestParam(required = false) String severity,
                         @RequestParam(required = false) String description,
                         @RequestParam(required = false) String resolution,
                         @RequestParam(required = false) String cwe,
                         @RequestParam(required = false) String refs,
                         @RequestParam(required = false) String easeOfResolution,
                         Authentication authentication,
                         RedirectAttributes redirectAttributes) {
        if (name == null || name.isBlank()) {
            redirectAttributes.addFlashAttribute("errorMessage", "Template name is required.");
            return "redirect:/user/templates";
        }
        if (templateRepository.existsByNameIgnoreCase(name.trim())) {
            redirectAttributes.addFlashAttribute("errorMessage", "A template named '" + name.trim() + "' already exists.");
            return "redirect:/user/templates";
        }
        VulnTemplate t = new VulnTemplate();
        fill(t, name, severity, description, resolution, cwe, refs, easeOfResolution);
        templateRepository.save(t);
        activityService.log(authentication.getName(), "CREATE", "Template", t.getId(),
                "Created template '" + t.getName() + "'", null);
        redirectAttributes.addFlashAttribute("successMessage", "Template created.");
        return "redirect:/user/templates";
    }

    @PostMapping("/user/templates/{id}/edit")
    public String edit(@PathVariable Long id,
                       @RequestParam String name,
                       @RequestParam(required = false) String severity,
                       @RequestParam(required = false) String description,
                       @RequestParam(required = false) String resolution,
                       @RequestParam(required = false) String cwe,
                       @RequestParam(required = false) String refs,
                       @RequestParam(required = false) String easeOfResolution,
                       Authentication authentication,
                       RedirectAttributes redirectAttributes) {
        VulnTemplate t = templateRepository.findById(id).orElseThrow();
        fill(t, name, severity, description, resolution, cwe, refs, easeOfResolution);
        templateRepository.save(t);
        activityService.log(authentication.getName(), "UPDATE", "Template", id, "Edited template '" + t.getName() + "'", null);
        redirectAttributes.addFlashAttribute("successMessage", "Template updated.");
        return "redirect:/user/templates";
    }

    @PostMapping("/admin/templates/{id}/delete")
    public String delete(@PathVariable Long id, Authentication authentication,
                         RedirectAttributes redirectAttributes) {
        templateRepository.findById(id).ifPresent(t -> {
            templateRepository.delete(t);
            activityService.log(authentication.getName(), "DELETE", "Template", id, "Deleted template '" + t.getName() + "'", null);
        });
        redirectAttributes.addFlashAttribute("successMessage", "Template deleted.");
        return "redirect:/user/templates";
    }

    // Export the whole knowledge base as CSV
    @GetMapping("/user/templates/export")
    public void export(HttpServletResponse response) throws IOException {
        response.setContentType("text/csv; charset=UTF-8");
        response.setHeader("Content-Disposition", "attachment; filename=\"cyberpro-knowledge-base.csv\"");
        PrintWriter writer = response.getWriter();
        writer.println("Name,Severity,CWE,Ease of Resolution,Description,Resolution,References");
        for (VulnTemplate t : templateRepository.findAllByOrderByNameAsc()) {
            writer.println(csv(t.getName()) + "," + csv(t.getSeverity()) + "," + csv(t.getCwe()) + ","
                    + csv(t.getEaseOfResolution()) + "," + csv(t.getDescription()) + ","
                    + csv(t.getResolution()) + "," + csv(t.getRefs()));
        }
        writer.flush();
    }

    // Import templates from CSV (same columns as the export); existing names are skipped
    @PostMapping("/user/templates/import")
    public String importCsv(@RequestParam("file") MultipartFile file, Authentication authentication,
                            RedirectAttributes redirectAttributes) throws IOException {
        if (file == null || file.isEmpty()) {
            redirectAttributes.addFlashAttribute("errorMessage", "Choose a CSV file to import.");
            return "redirect:/user/templates";
        }
        String text = new String(file.getBytes(), StandardCharsets.UTF_8);
        if (text.startsWith("﻿")) text = text.substring(1);
        List<List<String>> rows = CsvReportParser.readCsv(text);
        if (rows.isEmpty()) {
            redirectAttributes.addFlashAttribute("errorMessage", "The CSV file is empty.");
            return "redirect:/user/templates";
        }
        Map<String, Integer> col = new HashMap<>();
        List<String> header = rows.get(0);
        for (int i = 0; i < header.size(); i++) {
            col.put(header.get(i).toLowerCase().replaceAll("[^a-z]", ""), i);
        }
        if (!col.containsKey("name")) {
            redirectAttributes.addFlashAttribute("errorMessage", "CSV needs a 'Name' column.");
            return "redirect:/user/templates";
        }
        int created = 0, skipped = 0;
        for (int r = 1; r < rows.size(); r++) {
            List<String> row = rows.get(r);
            String name = cell(row, col.get("name"));
            if (name == null || templateRepository.existsByNameIgnoreCase(name)) {
                skipped++;
                continue;
            }
            VulnTemplate t = new VulnTemplate();
            fill(t, name, cell(row, col.get("severity")), cell(row, col.get("description")),
                    cell(row, col.get("resolution")), cell(row, col.get("cwe")),
                    cell(row, col.get("references")), cell(row, col.get("easeofresolution")));
            templateRepository.save(t);
            created++;
        }
        activityService.log(authentication.getName(), "IMPORT", "Template", null,
                "Imported " + created + " template(s) from " + file.getOriginalFilename(), null);
        redirectAttributes.addFlashAttribute("successMessage",
                created + " template(s) imported, " + skipped + " skipped (duplicates or empty).");
        return "redirect:/user/templates";
    }

    private void fill(VulnTemplate t, String name, String severity, String description, String resolution,
                      String cwe, String refs, String ease) {
        t.setName(InventoryService.truncate(name.trim(), 255));
        t.setSeverity(InventoryService.normalizeSeverity(severity));
        t.setDescription(InventoryService.truncate(description, 4000));
        t.setResolution(InventoryService.truncate(resolution, 4000));
        t.setCwe(cwe == null || cwe.isBlank() ? null : cwe.trim());
        t.setRefs(InventoryService.truncate(refs, 2000));
        t.setEaseOfResolution(ease == null || ease.isBlank() ? null : ease.trim().toLowerCase());
    }

    private static String cell(List<String> row, Integer index) {
        if (index == null || index >= row.size()) return null;
        String v = row.get(index).trim();
        return v.isEmpty() ? null : v;
    }

    private static String csv(String value) {
        return value == null ? "\"\"" : "\"" + value.replace("\"", "\"\"") + "\"";
    }

    private static boolean contains(String value, String query) {
        return value != null && value.toLowerCase().contains(query);
    }
}
