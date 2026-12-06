package com.project.cyberpro;

import java.util.List;

import org.springframework.data.jpa.repository.JpaRepository;

import com.project.cyberpro.entity.CommandRun;

public interface CommandRunRepository extends JpaRepository<CommandRun, Long> {

    List<CommandRun> findTop100ByOrderByIdDesc();

    List<CommandRun> findByProjectId(Long projectId);
}
