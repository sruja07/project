package com.project.cyberpro;

import java.util.List;
import java.util.Optional;

import org.springframework.data.jpa.repository.JpaRepository;

import com.project.cyberpro.entity.NetService;

public interface NetServiceRepository extends JpaRepository<NetService, Long> {

    List<NetService> findByHostId(Long hostId);

    List<NetService> findByHostProjectId(Long projectId);

    Optional<NetService> findFirstByHostIdAndPortAndProtocolIgnoreCase(Long hostId, Integer port, String protocol);

    long countByHostId(Long hostId);
}
