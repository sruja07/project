package com.project.cyberpro;

import java.util.List;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.transaction.annotation.Transactional;

import com.project.cyberpro.entity.VulnComment;

public interface VulnCommentRepository extends JpaRepository<VulnComment, Long> {

    List<VulnComment> findByVulnerabilityIdOrderByCreatedAtAsc(Long vulnerabilityId);

    long countByVulnerabilityId(Long vulnerabilityId);

    @Transactional
    void deleteByVulnerabilityId(Long vulnerabilityId);
}
