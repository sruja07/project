package com.project.cyberpro;

import java.util.List;

import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;

import com.project.cyberpro.entity.ActivityLog;
import com.project.cyberpro.entity.CommandRun;

/**
 * Activity feed + tool run history (Faraday "Activity" and "Commands" views),
 * plus the built-in REST API documentation page.
 */
@Controller
public class ActivityController {

    private final ActivityLogRepository activityLogRepository;
    private final CommandRunRepository commandRunRepository;
    private final AccessService accessService;

    public ActivityController(ActivityLogRepository activityLogRepository,
                              CommandRunRepository commandRunRepository,
                              AccessService accessService) {
        this.activityLogRepository = activityLogRepository;
        this.commandRunRepository = commandRunRepository;
        this.accessService = accessService;
    }

    @GetMapping("/user/activity")
    public String activity(@RequestParam(required = false) Long projectId,
                           @RequestParam(required = false) String action,
                           @RequestParam(required = false) String username,
                           Authentication authentication, Model model) {
        List<ActivityLog> entries = projectId != null
                ? activityLogRepository.findTop200ByProjectIdOrderByIdDesc(projectId)
                : activityLogRepository.findTop200ByOrderByIdDesc();
        entries = accessService.filter(authentication, entries, ActivityLog::getProject);
        if (action != null && !action.isBlank()) {
            entries = entries.stream().filter(a -> action.equalsIgnoreCase(a.getAction())).toList();
        }
        if (username != null && !username.isBlank()) {
            entries = entries.stream().filter(a -> username.equalsIgnoreCase(a.getUsername())).toList();
        }

        List<CommandRun> runs = accessService.filter(authentication,
                commandRunRepository.findTop100ByOrderByIdDesc(), CommandRun::getProject);
        if (projectId != null) {
            runs = runs.stream().filter(r -> r.getProject() != null && projectId.equals(r.getProject().getId())).toList();
        }

        model.addAttribute("entries", entries);
        model.addAttribute("runs", runs);
        model.addAttribute("projects", accessService.visibleProjects(authentication));
        model.addAttribute("selectedProjectId", projectId);
        model.addAttribute("selectedAction", action == null ? "" : action);
        model.addAttribute("selectedUser", username == null ? "" : username);
        return "activity";
    }

    @GetMapping("/user/api-docs")
    public String apiDocs() {
        return "api-docs";
    }
}
