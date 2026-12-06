package com.project.cyberpro.entity;

import java.time.LocalDateTime;

import jakarta.persistence.*;

// Discussion thread entry on a finding
@Entity
@Table(name = "vuln_comments")
public class VulnComment {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "vulnerability_id", nullable = false)
    private vulnerability vulnerability;

    private String author;

    @Column(length = 2000, nullable = false)
    private String text;

    private LocalDateTime createdAt;

    @PrePersist
    public void beforeSave() {
        if (createdAt == null) {
            createdAt = LocalDateTime.now();
        }
    }

    public Long getId() { return id; }

    public vulnerability getVulnerability() { return vulnerability; }
    public void setVulnerability(vulnerability vulnerability) { this.vulnerability = vulnerability; }

    public String getAuthor() { return author; }
    public void setAuthor(String author) { this.author = author; }

    public String getText() { return text; }
    public void setText(String text) { this.text = text; }

    public LocalDateTime getCreatedAt() { return createdAt; }
}
