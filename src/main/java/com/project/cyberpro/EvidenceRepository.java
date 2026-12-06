package com.project.cyberpro;

import java.util.List;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.transaction.annotation.Transactional;

import com.project.cyberpro.entity.Evidence;

public interface EvidenceRepository extends JpaRepository<Evidence, Long> {

    List<Evidence> findByVulnerabilityIdOrderByCreatedAtAsc(Long vulnerabilityId);

    @Transactional
    void deleteByVulnerabilityId(Long vulnerabilityId);
}
