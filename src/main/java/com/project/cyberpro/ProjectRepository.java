package com.project.cyberpro;

import java.util.List;

import org.springframework.data.jpa.repository.JpaRepository;

import com.project.cyberpro.entity.Project;

public interface ProjectRepository extends JpaRepository<Project, Long> {

    // Fetch only projects assigned to a specific user (by userName/email)
    List<Project> findByAssignedUsers_UserName(String userName);
}
