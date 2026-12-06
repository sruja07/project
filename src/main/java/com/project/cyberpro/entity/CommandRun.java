package com.project.cyberpro.entity;

import java.time.Duration;
import java.time.LocalDateTime;

import jakarta.persistence.*;

// One execution of a tool: report import, live scan or API upload (Faraday "Commands")
@Entity
@Table(name = "commands")
public class CommandRun {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    // nmap, nessus, zap, cyberpro-scanner, ...
    private String tool;

    @Column(length = 500)
    private String command;

    // report / scan / api
    private String importSource;

    private String fileName;

    private String username;

    @ManyToOne
    @JoinColumn(name = "project_id")
    private Project project;

    private LocalDateTime startedAt;

    private LocalDateTime finishedAt;

    private Integer hostsCreated = 0;

    private Integer servicesCreated = 0;

    private Integer vulnsCreated = 0;

    // success / error
    private String status = "success";

    @Column(length = 1000)
    private String message;

    public String getDurationLabel() {
        if (startedAt == null || finishedAt == null) {
            return "-";
        }
        long millis = Duration.between(startedAt, finishedAt).toMillis();
        return millis < 1000 ? millis + " ms" : String.format("%.1f s", millis / 1000.0);
    }

    public Long getId() { return id; }

    public String getTool() { return tool; }
    public void setTool(String tool) { this.tool = tool; }

    public String getCommand() { return command; }
    public void setCommand(String command) { this.command = command; }

    public String getImportSource() { return importSource; }
    public void setImportSource(String importSource) { this.importSource = importSource; }

    public String getFileName() { return fileName; }
    public void setFileName(String fileName) { this.fileName = fileName; }

    public String getUsername() { return username; }
    public void setUsername(String username) { this.username = username; }

    public Project getProject() { return project; }
    public void setProject(Project project) { this.project = project; }

    public LocalDateTime getStartedAt() { return startedAt; }
    public void setStartedAt(LocalDateTime startedAt) { this.startedAt = startedAt; }

    public LocalDateTime getFinishedAt() { return finishedAt; }
    public void setFinishedAt(LocalDateTime finishedAt) { this.finishedAt = finishedAt; }

    public Integer getHostsCreated() { return hostsCreated; }
    public void setHostsCreated(Integer hostsCreated) { this.hostsCreated = hostsCreated; }

    public Integer getServicesCreated() { return servicesCreated; }
    public void setServicesCreated(Integer servicesCreated) { this.servicesCreated = servicesCreated; }

    public Integer getVulnsCreated() { return vulnsCreated; }
    public void setVulnsCreated(Integer vulnsCreated) { this.vulnsCreated = vulnsCreated; }

    public String getStatus() { return status; }
    public void setStatus(String status) { this.status = status; }

    public String getMessage() { return message; }
    public void setMessage(String message) { this.message = message; }
}
