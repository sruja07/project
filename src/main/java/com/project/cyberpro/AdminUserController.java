package com.project.cyberpro;

import java.util.HashSet;
import java.util.Set;

import org.springframework.security.core.Authentication;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;

import com.project.cyberpro.entity.Project;
import com.project.cyberpro.entity.Role;
import com.project.cyberpro.entity.User;

@Controller
@RequestMapping("/admin/users")
public class AdminUserController {

    private final UserRepository userRepository;
    private final RoleRepository roleRepository;
    private final ProjectRepository projectRepository;
    private final UserService userService;
    private final PasswordEncoder passwordEncoder;
    private final ActivityService activityService;

    public AdminUserController(UserRepository userRepository,
                               RoleRepository roleRepository,
                               ProjectRepository projectRepository,
                               UserService userService,
                               PasswordEncoder passwordEncoder,
                               ActivityService activityService) {
        this.userRepository = userRepository;
        this.roleRepository = roleRepository;
        this.projectRepository = projectRepository;
        this.userService = userService;
        this.passwordEncoder = passwordEncoder;
        this.activityService = activityService;
    }

    @GetMapping
    public String listUsers(Model model) {
        model.addAttribute("users", userRepository.findAll());
        model.addAttribute("roles", roleRepository.findAll());
        model.addAttribute("projects", projectRepository.findAll());
        return "admin-users";
    }

    @PostMapping
    public String createUser(@RequestParam String userName,
                             @RequestParam String password,
                             @RequestParam Integer roleId,
                             Authentication authentication,
                             RedirectAttributes redirectAttributes) {
        if (userName == null || userName.isBlank() || password == null || password.isBlank()) {
            redirectAttributes.addFlashAttribute("errorMessage", "Email and password are required.");
            return "redirect:/admin/users";
        }

        try {
            User created = userService.createUserWithRole(userName.trim(), password, roleId);
            activityService.log(authentication.getName(), "CREATE", "User", (long) created.getUserId(),
                    "Created user " + created.getUserName(), null);
            redirectAttributes.addFlashAttribute("successMessage", "User created successfully.");
        } catch (IllegalArgumentException ex) {
            redirectAttributes.addFlashAttribute("errorMessage", ex.getMessage());
        }
        return "redirect:/admin/users";
    }

    // Change a user's role (ADMIN / USER)
    @PostMapping("/{id}/role")
    public String changeRole(@PathVariable Integer id, @RequestParam Integer roleId,
                             Authentication authentication, RedirectAttributes redirectAttributes) {
        User user = userRepository.findById(id).orElseThrow();
        if (user.getUserName().equals(authentication.getName())) {
            redirectAttributes.addFlashAttribute("errorMessage", "You cannot change your own role.");
            return "redirect:/admin/users";
        }
        Role role = roleRepository.findById(roleId).orElseThrow();
        Set<Role> roles = new HashSet<>();
        roles.add(role);
        user.setRoles(roles);
        userRepository.save(user);
        activityService.log(authentication.getName(), "UPDATE", "User", (long) id,
                "Changed role of " + user.getUserName() + " to " + role.getRoleName(), null);
        redirectAttributes.addFlashAttribute("successMessage", "Role updated for " + user.getUserName() + ".");
        return "redirect:/admin/users";
    }

    // Reset a user's password (stored with BCrypt)
    @PostMapping("/{id}/password")
    public String resetPassword(@PathVariable Integer id, @RequestParam String newPassword,
                                Authentication authentication, RedirectAttributes redirectAttributes) {
        if (newPassword == null || newPassword.length() < 6) {
            redirectAttributes.addFlashAttribute("errorMessage", "New password must be at least 6 characters.");
            return "redirect:/admin/users";
        }
        User user = userRepository.findById(id).orElseThrow();
        user.setUserPassword(passwordEncoder.encode(newPassword));
        userRepository.save(user);
        activityService.log(authentication.getName(), "UPDATE", "User", (long) id,
                "Reset password of " + user.getUserName(), null);
        redirectAttributes.addFlashAttribute("successMessage", "Password reset for " + user.getUserName() + ".");
        return "redirect:/admin/users";
    }

    @PostMapping("/{id}/delete")
    public String deleteUser(@PathVariable Integer id, Authentication authentication,
                             RedirectAttributes redirectAttributes) {
        User user = userRepository.findById(id).orElseThrow();
        if (user.getUserName().equals(authentication.getName())) {
            redirectAttributes.addFlashAttribute("errorMessage", "You cannot delete your own account.");
            return "redirect:/admin/users";
        }
        // Remove project assignments first so the join table has no dangling rows
        for (Project p : projectRepository.findByAssignedUsers_UserName(user.getUserName())) {
            p.getAssignedUsers().removeIf(u -> u.getUserId() == user.getUserId());
            projectRepository.save(p);
        }
        user.getRoles().clear();
        userRepository.save(user);
        userRepository.delete(user);
        activityService.log(authentication.getName(), "DELETE", "User", (long) id,
                "Deleted user " + user.getUserName(), null);
        redirectAttributes.addFlashAttribute("successMessage", "User " + user.getUserName() + " deleted.");
        return "redirect:/admin/users";
    }
}
