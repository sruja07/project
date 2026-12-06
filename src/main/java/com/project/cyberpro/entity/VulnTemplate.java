package com.project.cyberpro.entity;

import java.time.LocalDateTime;

import jakarta.persistence.*;

// Knowledge-base entry used to pre-fill new findings (Faraday "Vulnerability Templates")
@Entity
@Table(name = "vuln_templates")
public class VulnTemplate {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(nullable = false)
    private String name;

    @Column(length = 4000)
    private String description;

    private String severity = "Medium";

    @Column(length = 4000)
    private String resolution;

    private String cwe;

    @Column(length = 2000)
    private String refs;

    private String easeOfResolution;

    private LocalDateTime createdAt;

    @PrePersist
    public void beforeSave() {
        if (createdAt == null) {
            createdAt = LocalDateTime.now();
        }
    }

    public Long getId() { return id; }

    public String getName() { return name; }
    public void setName(String name) { this.name = name; }

    public String getDescription() { return description; }
    public void setDescription(String description) { this.description = description; }

    public String getSeverity() { return severity; }
    public void setSeverity(String severity) { this.severity = severity; }

    public String getResolution() { return resolution; }
    public void setResolution(String resolution) { this.resolution = resolution; }

    public String getCwe() { return cwe; }
    public void setCwe(String cwe) { this.cwe = cwe; }

    public String getRefs() { return refs; }
    public void setRefs(String refs) { this.refs = refs; }

    public String getEaseOfResolution() { return easeOfResolution; }
    public void setEaseOfResolution(String easeOfResolution) { this.easeOfResolution = easeOfResolution; }

    public LocalDateTime getCreatedAt() { return createdAt; }
}
