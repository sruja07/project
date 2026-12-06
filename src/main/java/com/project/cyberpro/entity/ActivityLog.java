package com.project.cyberpro.entity;

import java.time.LocalDateTime;

import jakarta.persistence.*;

// Audit trail / activity feed entry (who did what, when, in which workspace)
@Entity
@Table(name = "activity_log")
public class ActivityLog {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    private String username;

    // CREATE, UPDATE, DELETE, IMPORT, SCAN, COMMENT, ...
    private String action;

    // Vulnerability, Host, Service, Project, ...
    private String objectType;

    private Long objectId;

    @Column(length = 1000)
    private String details;

    @ManyToOne
    @JoinColumn(name = "project_id")
    private Project project;

    private LocalDateTime createdAt;

    @PrePersist
    public void beforeSave() {
        if (createdAt == null) {
            createdAt = LocalDateTime.now();
        }
    }

    public Long getId() { return id; }

    public String getUsername() { return username; }
    public void setUsername(String username) { this.username = username; }

    public String getAction() { return action; }
    public void setAction(String action) { this.action = action; }

    public String getObjectType() { return objectType; }
    public void setObjectType(String objectType) { this.objectType = objectType; }

    public Long getObjectId() { return objectId; }
    public void setObjectId(Long objectId) { this.objectId = objectId; }

    public String getDetails() { return details; }
    public void setDetails(String details) { this.details = details; }

    public Project getProject() { return project; }
    public void setProject(Project project) { this.project = project; }

    public LocalDateTime getCreatedAt() { return createdAt; }
}
