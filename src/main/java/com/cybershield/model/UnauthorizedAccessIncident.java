package com.cybershield.model;

import com.cybershield.enums.IncidentStatus;
import com.cybershield.enums.Severity;
import java.time.LocalDateTime;

/**
 * Represents an unauthorized access cybersecurity incident.
 */
public class UnauthorizedAccessIncident extends Incident {

    private String accessType;
    private String targetResource;
    private String attemptedBy;

    public UnauthorizedAccessIncident() {
        super();
    }

    /**
     * Controlled hydration constructor for DAO ResultSet mapping and incident creation.
     */
    public UnauthorizedAccessIncident(int incidentId, String title, String description,
                                      IncidentStatus status, Severity severity, LocalDateTime reportedAt,
                                      String sourceAddress, String affectedAsset, int riskScore,
                                      String accessType, String targetResource, String attemptedBy) {
        super(incidentId, title, description, status, severity, reportedAt,
                sourceAddress, affectedAsset, riskScore);
        this.accessType = (accessType != null) ? accessType.trim() : null;
        this.targetResource = (targetResource != null) ? targetResource.trim() : null;
        this.attemptedBy = (attemptedBy != null) ? attemptedBy.trim() : null;
    }

    public String getAccessType() {
        return accessType;
    }

    public String getTargetResource() {
        return targetResource;
    }

    public String getAttemptedBy() {
        return attemptedBy;
    }

    /**
     * Updates unauthorized access type and target resource details.
     */
    public void updtAccessDtls(String accessType, String targetResource) {
        if (accessType == null || accessType.isBlank()) {
            throw new IllegalArgumentException("Access type cannot be null or blank.");
        }
        if (targetResource == null || targetResource.isBlank()) {
            throw new IllegalArgumentException("Target resource cannot be null or blank.");
        }
        this.accessType = accessType.trim();
        this.targetResource = targetResource.trim();
    }

    @Override
    public String getIncidentType() {
        return "UNAUTHORIZED_ACCESS";
    }
}
