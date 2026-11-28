package com.harshit.securitymonitor.entity;

import jakarta.persistence.*;
import lombok.Data;
import java.time.LocalDateTime;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;

@Entity
@Table(name = "threat_alerts")
@Data
@JsonIgnoreProperties({"hibernateLazyInitializer", "handler"})
public class ThreatAlert {

    public static final String SEVERITY_LOW = "LOW";
    public static final String SEVERITY_MEDIUM = "MEDIUM";
    public static final String SEVERITY_HIGH = "HIGH";
    public static final String SEVERITY_CRITICAL = "CRITICAL";
    public static final String STATUS_OPEN = "OPEN";
    public static final String STATUS_INVESTIGATING = "INVESTIGATING";
    public static final String STATUS_RESOLVED = "RESOLVED";
    public static final String STATUS_FALSE_POSITIVE = "FALSE_POSITIVE";

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Integer id;

    @Column(name = "user_id")
    private Integer userId;

    @Column(name = "reason")
    private String reason;

    @Column(name = "created_at")
    private LocalDateTime createdAt;

    @Column(name = "severity", nullable = false)
    private String severity = SEVERITY_HIGH;

    @Column(name = "status", nullable = false)
    private String status = STATUS_OPEN;

    @Column(name = "ip_address")
    private String ipAddress;

    @Column(name = "resolved_by")
    private String resolvedBy;

    @Column(name = "resolved_at")
    private LocalDateTime resolvedAt;

    @Column(name = "resolution_notes", length = 2000)
    private String resolutionNotes;

    // Default constructor (important for JPA + Swagger)
    public ThreatAlert() {}


}
