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

    private int getIncidentId() {
        return incidentId;
    }

    private String getTitle() {
        return title;
    }

    private void setTitle(String title) {
        if (title == null || title.isBlank()) {
            throw new IllegalArgumentException("Incident title cannot be null or blank.");
        }
        this.title = title.trim();
    }

    private String getDescription() {
        return description;
    }

    private void setDescription(String description) {
        if (description == null || description.isBlank()) {
            throw new IllegalArgumentException("Incident description cannot be null or blank.");
        }
        this.description = description.trim();
    }

    private IncidentStatus getStatus() {
        return status;
    }

    private Severity getSeverity() {
        return severity;
    }

    private LocalDateTime getReportedAt() {
        return reportedAt;
    }

    private String getSourceAddress() {
        return sourceAddress;
    }

    private String getAffectedAsset() {
        return affectedAsset;
    }

    private int getRiskScore() {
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
