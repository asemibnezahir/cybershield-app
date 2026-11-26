package com.cybershield.model;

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

    private String getAccessType() {
        return accessType;
    }

    private String getTargetResource() {
        return targetResource;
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
