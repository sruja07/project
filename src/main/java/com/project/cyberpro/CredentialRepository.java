package com.project.cyberpro;

import java.util.List;

import org.springframework.data.jpa.repository.JpaRepository;

import com.project.cyberpro.entity.Credential;

public interface CredentialRepository extends JpaRepository<Credential, Long> {

    List<Credential> findByHostId(Long hostId);

    List<Credential> findByProjectId(Long projectId);

    List<Credential> findByServiceId(Long serviceId);
}
