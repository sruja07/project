package com.project.cyberpro;

import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

import com.project.cyberpro.entity.Role;
import com.project.cyberpro.entity.User;

@Service
public class UserService {

    private final UserRepository userRepository;
    private final RoleRepository roleRepository;
    private final PasswordEncoder passwordEncoder;

    public UserService(UserRepository userRepository,
                       RoleRepository roleRepository,
                       PasswordEncoder passwordEncoder) {
        this.userRepository = userRepository;
        this.roleRepository = roleRepository;
        this.passwordEncoder = passwordEncoder;
    }

    public User createUser(String userName, String password) {

        User user = new User();

        user.setUserName(userName);

        // Automatically hash the password
        user.setUserPassword(passwordEncoder.encode(password));

        return userRepository.save(user);
    }

    // Create a user with a selected role and BCrypt-hashed password
    public User createUserWithRole(String userName, String password, Integer roleId) {
        if (userRepository.findByUserName(userName).isPresent()) {
            throw new IllegalArgumentException("A user with this email already exists.");
        }

        Role role = roleRepository.findById(roleId)
                .orElseThrow(() -> new IllegalArgumentException("Invalid role selected."));

        User user = new User();
        user.setUserName(userName);
        user.setUserPassword(passwordEncoder.encode(password));
        user.getRoles().add(role);

        return userRepository.save(user);
    }
}