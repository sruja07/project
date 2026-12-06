package com.project.cyberpro;

import java.util.List;
import java.util.stream.Collectors;

import org.springframework.security.core.Authentication;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;

import com.project.cyberpro.entity.User;

@Controller
public class ProfileController {

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;

    public ProfileController(UserRepository userRepository, PasswordEncoder passwordEncoder) {
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
    }

    // Shows the logged-in user's email and role(s)
    @GetMapping("/user/profile")
    public String showProfile(Authentication authentication, Model model) {
        String email = authentication.getName();
        List<String> roles = authentication.getAuthorities().stream()
                .map(a -> a.getAuthority().replace("ROLE_", ""))
                .collect(Collectors.toList());

        User user = userRepository.findByUserName(email).orElse(null);

        model.addAttribute("email", email);
        model.addAttribute("roles", roles);
        model.addAttribute("userId", user != null ? user.getUserId() : null);
        return "profile";
    }

    @GetMapping("/user/settings")
    public String showSettings(Authentication authentication, Model model) {
        model.addAttribute("email", authentication.getName());
        return "settings";
    }

    // Allow logged-in user to update their own password securely with BCrypt
    @PostMapping("/user/settings/password")
    public String changePassword(@RequestParam String currentPassword,
                                 @RequestParam String newPassword,
                                 Authentication authentication,
                                 RedirectAttributes redirectAttributes) {
        if (newPassword == null || newPassword.isBlank()) {
            redirectAttributes.addFlashAttribute("errorMessage", "New password cannot be empty.");
            return "redirect:/user/settings";
        }

        User user = userRepository.findByUserName(authentication.getName()).orElseThrow();
        if (!passwordEncoder.matches(currentPassword, user.getUserPassword())) {
            redirectAttributes.addFlashAttribute("errorMessage", "Current password is incorrect.");
            return "redirect:/user/settings";
        }

        user.setUserPassword(passwordEncoder.encode(newPassword));
        userRepository.save(user);
        redirectAttributes.addFlashAttribute("successMessage", "Password updated successfully.");
        return "redirect:/user/settings";
    }
}
