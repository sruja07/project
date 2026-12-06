package com.project.cyberpro;

import java.util.List;
import java.util.Optional;

import org.springframework.data.jpa.repository.JpaRepository;

import com.project.cyberpro.entity.Host;

public interface HostRepository extends JpaRepository<Host, Long> {

    List<Host> findByProjectId(Long projectId);

    // Used for de-duplication when importing reports
    Optional<Host> findFirstByIpAndProjectId(String ip, Long projectId);

    Optional<Host> findFirstByIpAndProjectIsNull(String ip);
}
