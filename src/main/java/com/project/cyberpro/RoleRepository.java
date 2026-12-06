package com.project.cyberpro;

import java.util.Optional;

import org.springframework.data.jpa.repository.JpaRepository;

import com.project.cyberpro.entity.Role;

public interface RoleRepository extends JpaRepository<Role, Integer> {

    Optional<Role> findByRoleNameIgnoreCase(String roleName);
}
