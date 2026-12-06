package com.project.cyberpro.entity;

import java.time.LocalDateTime;

import jakarta.persistence.*;

// A discovered asset (IP / hostname) inside a workspace (Faraday "Host")
@Entity
@Table(name = "hosts")
public class Host {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(nullable = false)
    private String ip;

    private String hostname;

    private String os;

    private String mac;

    @Column(length = 1000)
    private String description;

    // "Owned" = the tester compromised this host
    private Boolean owned;

    // Business-critical asset flag
    private Boolean important;

    @ManyToOne
    @JoinColumn(name = "project_id")
    private Project project;

    private LocalDateTime createdAt;

    private LocalDateTime updatedAt;

    @PrePersist
    public void beforeSave() {
        if (createdAt == null) {
            createdAt = LocalDateTime.now();
        }
        updatedAt = LocalDateTime.now();
    }

    @PreUpdate
    public void beforeUpdate() {
        updatedAt = LocalDateTime.now();
    }

    // Friendly label used in dropdowns and tables
    public String getLabel() {
        if (hostname != null && !hostname.isBlank() && !hostname.equals(ip)) {
            return ip + " (" + hostname + ")";
        }
        return ip;
    }

    public boolean isOwnedFlag() {
        return Boolean.TRUE.equals(owned);
    }

    public boolean isImportantFlag() {
        return Boolean.TRUE.equals(important);
    }

    public Long getId() { return id; }

    public String getIp() { return ip; }
    public void setIp(String ip) { this.ip = ip; }

    public String getHostname() { return hostname; }
    public void setHostname(String hostname) { this.hostname = hostname; }

    public String getOs() { return os; }
    public void setOs(String os) { this.os = os; }

    public String getMac() { return mac; }
    public void setMac(String mac) { this.mac = mac; }

    public String getDescription() { return description; }
    public void setDescription(String description) { this.description = description; }

    public Boolean getOwned() { return owned; }
    public void setOwned(Boolean owned) { this.owned = owned; }

    public Boolean getImportant() { return important; }
    public void setImportant(Boolean important) { this.important = important; }

    public Project getProject() { return project; }
    public void setProject(Project project) { this.project = project; }

    public LocalDateTime getCreatedAt() { return createdAt; }
    public LocalDateTime getUpdatedAt() { return updatedAt; }
}
