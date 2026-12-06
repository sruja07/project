package com.project.cyberpro;

import java.util.List;

import org.springframework.data.jpa.repository.JpaRepository;

import com.project.cyberpro.entity.ActivityLog;

public interface ActivityLogRepository extends JpaRepository<ActivityLog, Long> {

    List<ActivityLog> findTop200ByOrderByIdDesc();

    List<ActivityLog> findTop200ByProjectIdOrderByIdDesc(Long projectId);

    List<ActivityLog> findByObjectTypeAndObjectIdOrderByIdDesc(String objectType, Long objectId);

    List<ActivityLog> findByProjectId(Long projectId);
}
