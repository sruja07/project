package com.project.cyberpro.entity;

import java.time.LocalDateTime;

import jakarta.persistence.*;

// A network service (port/protocol) running on a host (Faraday "Service")
@Entity
@Table(name = "services")
public class NetService {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    // e.g. http, ssh, mysql
    private String name;

    @Column(nullable = false)
    private Integer port;

    // tcp / udp
    private String protocol = "tcp";

    // open / closed / filtered
    private String status = "open";

    // Product banner, e.g. "OpenSSH 8.9p1"
    private String version;

    @Column(length = 1000)
    private String description;

    @ManyToOne(optional = false)
    @JoinColumn(name = "host_id", nullable = false)
    private Host host;

    private LocalDateTime createdAt;

    @PrePersist
    public void beforeSave() {
        if (createdAt == null) {
            createdAt = LocalDateTime.now();
        }
    }

    // e.g. "443/tcp https"
    public String getLabel() {
        String label = port + "/" + (protocol == null ? "tcp" : protocol);
        if (name != null && !name.isBlank()) {
            label += " " + name;
        }
        return label;
    }

    public Long getId() { return id; }

    public String getName() { return name; }
    public void setName(String name) { this.name = name; }

    public Integer getPort() { return port; }
    public void setPort(Integer port) { this.port = port; }

    public String getProtocol() { return protocol; }
    public void setProtocol(String protocol) { this.protocol = protocol; }

    public String getStatus() { return status; }
    public void setStatus(String status) { this.status = status; }

    public String getVersion() { return version; }
    public void setVersion(String version) { this.version = version; }

    public String getDescription() { return description; }
    public void setDescription(String description) { this.description = description; }

    public Host getHost() { return host; }
    public void setHost(Host host) { this.host = host; }

    public LocalDateTime getCreatedAt() { return createdAt; }
}
