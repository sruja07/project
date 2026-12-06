package com.project.cyberpro.entity;

import java.time.LocalDateTime;

import jakarta.persistence.*;

// File attached to a finding as proof (screenshot, request dump, PoC script)
@Entity
@Table(name = "vuln_evidence")
public class Evidence {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "vulnerability_id", nullable = false)
    private vulnerability vulnerability;

    @Column(nullable = false)
    private String fileName;

    private String contentType;

    private Long fileSize;

    @Lob
    @Basic(fetch = FetchType.LAZY)
    @Column(columnDefinition = "LONGBLOB")
    private byte[] data;

    private String uploadedBy;

    private LocalDateTime createdAt;

    @PrePersist
    public void beforeSave() {
        if (createdAt == null) {
            createdAt = LocalDateTime.now();
        }
    }

    public boolean isImage() {
        return contentType != null && contentType.startsWith("image/");
    }

    // Human readable size, e.g. "12.4 KB"
    public String getSizeLabel() {
        long size = fileSize == null ? 0 : fileSize;
        if (size < 1024) return size + " B";
        if (size < 1024 * 1024) return String.format("%.1f KB", size / 1024.0);
        return String.format("%.1f MB", size / (1024.0 * 1024.0));
    }

    public Long getId() { return id; }

    public vulnerability getVulnerability() { return vulnerability; }
    public void setVulnerability(vulnerability vulnerability) { this.vulnerability = vulnerability; }

    public String getFileName() { return fileName; }
    public void setFileName(String fileName) { this.fileName = fileName; }

    public String getContentType() { return contentType; }
    public void setContentType(String contentType) { this.contentType = contentType; }

    public Long getFileSize() { return fileSize; }
    public void setFileSize(Long fileSize) { this.fileSize = fileSize; }

    public byte[] getData() { return data; }
    public void setData(byte[] data) { this.data = data; }

    public String getUploadedBy() { return uploadedBy; }
    public void setUploadedBy(String uploadedBy) { this.uploadedBy = uploadedBy; }

    public LocalDateTime getCreatedAt() { return createdAt; }
}
