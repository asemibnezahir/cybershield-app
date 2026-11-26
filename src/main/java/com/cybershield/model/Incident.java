package com.cybershield.model;

import com.cybershield.enums.IncidentStatus;
import com.cybershield.enums.Severity;
import java.time.LocalDateTime;

/**
 * Abstract base entity representing a reported cybersecurity incident.
 */
public abstract class Incident {

    private int incidentId;
    private String title;
    private String description;
    private IncidentStatus status;
    private Severity severity;
    private LocalDateTime reportedAt;
    private String sourceAddress;
    private String affectedAsset;
    private int riskScore;

    protected Incident() {
        this.status = IncidentStatus.OPEN;
        this.severity = Severity.LOW;
        this.reportedAt = LocalDateTime.now();
        this.riskScore = 0;
    }

    /**
     * Protected hydration constructor for concrete Incident subclasses and DAO mapping.
     */
    protected Incident(int incidentId, String title, String description,
                       IncidentStatus status, Severity severity, LocalDateTime reportedAt,
                       String sourceAddress, String affectedAsset, int riskScore) {
        if (incidentId < 0) {
            throw new IllegalArgumentException("Incident ID cannot be negative.");
        }
        if (riskScore < 0 || riskScore > 100) {
            throw new IllegalArgumentException("Risk score must be between 0 and 100.");
        }
        this.incidentId = incidentId;
        setTitle(title);
        setDescription(description);
        this.status = (status != null) ? status : IncidentStatus.OPEN;
        this.severity = (severity != null) ? severity : Severity.LOW;
        this.reportedAt = (reportedAt != null) ? reportedAt : LocalDateTime.now();
        this.sourceAddress = (sourceAddress != null) ? sourceAddress.trim() : null;
        this.affectedAsset = (affectedAsset != null) ? affectedAsset.trim() : null;
        this.riskScore = riskScore;
    }

    public int getIncidentId() {
        return incidentId;
    }

    /**
     * Assigns the database-generated ID once to an unpersisted incident instance.
     */
    public void assignGeneratedId(int incidentId) {
        if (incidentId <= 0) {
            throw new IllegalArgumentException("Generated incident ID must be positive.");
        }
        if (this.incidentId != 0 && this.incidentId != incidentId) {
            throw new IllegalStateException("Incident ID is already assigned.");
        }
        this.incidentId = incidentId;
    }

    public String getTitle() {
        return title;
    }

    private void setTitle(String title) {
        if (title == null || title.isBlank()) {
            throw new IllegalArgumentException("Incident title cannot be null or blank.");
        }
        this.title = title.trim();
    }

    public String getDescription() {
        return description;
    }

    private void setDescription(String description) {
        if (description == null || description.isBlank()) {
            throw new IllegalArgumentException("Incident description cannot be null or blank.");
        }
        this.description = description.trim();
    }

    public IncidentStatus getStatus() {
        return status;
    }

    public Severity getSeverity() {
        return severity;
    }

    public LocalDateTime getReportedAt() {
        return reportedAt;
    }

    public String getSourceAddress() {
        return sourceAddress;
    }

    public String getAffectedAsset() {
        return affectedAsset;
    }

    public int getRiskScore() {
        return riskScore;
    }

    /**
     * Updates the lifecycle status of this incident.
     */
    public void updateStatus(IncidentStatus status) {
        if (status == null) {
            throw new IllegalArgumentException("Incident status cannot be null.");
        }
        if (this.status == IncidentStatus.CLOSED && status != IncidentStatus.CLOSED) {
            throw new IllegalStateException("Closed incidents cannot transition back to an active status.");
        }
        this.status = status;
    }

    /**
     * Updates the evaluated severity level of this incident.
     */
    public void updateSeverity(Severity severity) {
        if (severity == null) {
            throw new IllegalArgumentException("Severity cannot be null.");
        }
        this.severity = severity;
    }

    /**
     * Marks this incident as CLOSED.
     */
    public void closeIncident() {
        this.status = IncidentStatus.CLOSED;
    }

    /**
     * Updates the incident risk score within the valid 0-100 range.
     */
    public void updateRiskScore(int score) {
        if (score < 0 || score > 100) {
            throw new IllegalArgumentException("Risk score must be between 0 and 100.");
        }
        this.riskScore = score;
    }

    /**
     * Returns the specific incident category represented by the concrete subclass.
     */
    public abstract String getIncidentType();
}
