package com.project.cyberpro;

import java.util.Comparator;
import java.util.List;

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
import com.project.cyberpro.entity.Project;

/**
 * Credentials found during an engagement (Faraday "Credentials" module).
 */
@Controller
public class CredentialController {

    private final CredentialRepository credentialRepository;
    private final HostRepository hostRepository;
    private final NetServiceRepository serviceRepository;
    private final AccessService accessService;
    private final ActivityService activityService;

    public CredentialController(CredentialRepository credentialRepository,
                                HostRepository hostRepository,
                                NetServiceRepository serviceRepository,
                                AccessService accessService,
                                ActivityService activityService) {
        this.credentialRepository = credentialRepository;
        this.hostRepository = hostRepository;
        this.serviceRepository = serviceRepository;
        this.accessService = accessService;
        this.activityService = activityService;
    }

    @GetMapping("/user/credentials")
    public String list(@RequestParam(required = false) Long projectId,
                       @RequestParam(required = false) Long hostId,
                       Authentication authentication, Model model) {
        List<Credential> credentials = accessService.filter(authentication, credentialRepository.findAll(),
                Credential::getProject);
        if (projectId != null) {
            credentials = credentials.stream()
                    .filter(c -> c.getProject() != null && projectId.equals(c.getProject().getId())).toList();
        }
        if (hostId != null) {
            credentials = credentials.stream()
                    .filter(c -> c.getHost() != null && hostId.equals(c.getHost().getId())).toList();
        }
        credentials = credentials.stream()
                .sorted(Comparator.comparing(Credential::getId).reversed()).toList();

        model.addAttribute("credentials", credentials);
        model.addAttribute("projects", accessService.visibleProjects(authentication));
        model.addAttribute("hosts", accessService.filter(authentication, hostRepository.findAll(), Host::getProject));
        model.addAttribute("selectedProjectId", projectId);
        model.addAttribute("selectedHostId", hostId);
        model.addAttribute("isAdmin", accessService.isAdmin(authentication));
        return "credentials";
    }

    @PostMapping("/user/credentials")
    public String create(@RequestParam String username,
                         @RequestParam(required = false) String password,
                         @RequestParam(required = false) String description,
                         @RequestParam(required = false) Long projectId,
                         @RequestParam(required = false) Long hostId,
                         @RequestParam(required = false) Long serviceId,
                         @RequestParam(required = false) String returnTo,
                         Authentication authentication,
                         RedirectAttributes redirectAttributes) {
        String back = "host".equals(returnTo) && hostId != null ? "redirect:/user/hosts/" + hostId : "redirect:/user/credentials";
        if (username == null || username.isBlank()) {
            redirectAttributes.addFlashAttribute("errorMessage", "Username is required.");
            return back;
        }
        Project project = accessService.resolveProject(authentication, projectId);
        Credential c = new Credential();
        c.setUsername(username.trim());
        c.setPassword(password);
        c.setDescription(description);
        if (hostId != null) {
            Host host = hostRepository.findById(hostId).orElseThrow();
            accessService.requireAccess(authentication, host.getProject());
            c.setHost(host);
            if (host.getProject() != null) project = host.getProject();
            if (serviceId != null) {
                serviceRepository.findById(serviceId)
                        .filter(s -> s.getHost().getId().equals(host.getId()))
                        .ifPresent(c::setService);
            }
        }
        c.setProject(project);
        c.setCreatedBy(authentication.getName());
        credentialRepository.save(c);
        activityService.log(authentication.getName(), "CREATE", "Credential", c.getId(),
                "Stored credential for '" + c.getUsername() + "'"
                        + (c.getHost() != null ? " on " + c.getHost().getIp() : ""), project);
        if (c.getHost() != null) {
            activityService.log(authentication.getName(), "CREATE", "Host", c.getHost().getId(),
                    "Credential added for '" + c.getUsername() + "'", project);
        }
        redirectAttributes.addFlashAttribute("successMessage", "Credential saved.");
        return back;
    }

    // The creator or an admin may delete a credential
    @PostMapping("/user/credentials/{id}/delete")
    public String delete(@PathVariable Long id, Authentication authentication,
                         RedirectAttributes redirectAttributes) {
        Credential c = credentialRepository.findById(id).orElseThrow();
        accessService.requireAccess(authentication, c.getProject());
        if (!accessService.isAdmin(authentication) && !authentication.getName().equals(c.getCreatedBy())) {
            redirectAttributes.addFlashAttribute("errorMessage", "Only the creator or an admin can delete this credential.");
            return "redirect:/user/credentials";
        }
        credentialRepository.delete(c);
        activityService.log(authentication.getName(), "DELETE", "Credential", id,
                "Deleted credential '" + c.getUsername() + "'", c.getProject());
        redirectAttributes.addFlashAttribute("successMessage", "Credential deleted.");
        return "redirect:/user/credentials";
    }
}
