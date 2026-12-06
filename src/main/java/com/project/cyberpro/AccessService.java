package com.project.cyberpro;

import java.util.Collection;
import java.util.List;
import java.util.Set;
import java.util.function.Function;
import java.util.stream.Collectors;

import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Service;

import com.project.cyberpro.entity.Project;

/**
 * Workspace scoping rules (like Faraday workspace permissions):
 *  - ADMIN sees every project and every object.
 *  - USER sees only projects assigned to them, plus objects that have no project (shared).
 */
@Service
public class AccessService {

    private final ProjectRepository projectRepository;

    public AccessService(ProjectRepository projectRepository) {
        this.projectRepository = projectRepository;
    }

    public boolean isAdmin(Authentication authentication) {
        return authentication != null && authentication.getAuthorities().stream()
                .anyMatch(a -> a.getAuthority().equals("ROLE_ADMIN"));
    }

    public List<Project> visibleProjects(Authentication authentication) {
        return isAdmin(authentication)
                ? projectRepository.findAll()
                : projectRepository.findByAssignedUsers_UserName(authentication.getName());
    }

    public Set<Long> visibleProjectIds(Authentication authentication) {
        return visibleProjects(authentication).stream().map(Project::getId).collect(Collectors.toSet());
    }

    // Objects without a project are shared and visible to everyone
    public boolean canSee(Authentication authentication, Project project) {
        if (project == null || isAdmin(authentication)) {
            return true;
        }
        return project.getAssignedUsers().stream()
                .anyMatch(u -> u.getUserName().equals(authentication.getName()));
    }

    // Throws 403 (handled by Spring Security -> /access-denied) when the user is out of scope
    public void requireAccess(Authentication authentication, Project project) {
        if (!canSee(authentication, project)) {
            throw new AccessDeniedException("You are not assigned to this workspace.");
        }
    }

    public void requireAdmin(Authentication authentication) {
        if (!isAdmin(authentication)) {
            throw new AccessDeniedException("Administrator role required.");
        }
    }

    // Load a project the user may write to (null when projectId is empty)
    public Project resolveProject(Authentication authentication, Long projectId) {
        if (projectId == null) {
            return null;
        }
        Project project = projectRepository.findById(projectId).orElse(null);
        requireAccess(authentication, project);
        return project;
    }

    // Generic list filter: keep items whose project is visible to the current user
    public <T> List<T> filter(Authentication authentication, Collection<T> items, Function<T, Project> projectOf) {
        if (isAdmin(authentication)) {
            return List.copyOf(items);
        }
        Set<Long> allowed = visibleProjectIds(authentication);
        return items.stream()
                .filter(item -> {
                    Project p = projectOf.apply(item);
                    return p == null || allowed.contains(p.getId());
                })
                .collect(Collectors.toList());
    }
}
