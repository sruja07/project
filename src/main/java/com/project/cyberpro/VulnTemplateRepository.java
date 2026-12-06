package com.project.cyberpro;

import java.util.List;

import org.springframework.data.jpa.repository.JpaRepository;

import com.project.cyberpro.entity.VulnTemplate;

public interface VulnTemplateRepository extends JpaRepository<VulnTemplate, Long> {

    List<VulnTemplate> findAllByOrderByNameAsc();

    boolean existsByNameIgnoreCase(String name);
}
