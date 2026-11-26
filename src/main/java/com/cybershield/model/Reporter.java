package com.cybershield.model;

import com.cybershield.enums.UserRole;
import java.util.List;

/**
 * Represents a user who submits and tracks cyber incident reports.
 */
public class Reporter extends User {

    private String organizationName;

    public Reporter() {
        super(UserRole.REPORTER);
    }

    private String getOrganizationName() {
        return organizationName;
    }

    private void setOrgName(String name) {
        if (name == null || name.isBlank()) {
            throw new IllegalArgumentException("Organization name cannot be null or blank.");
        }
        this.organizationName = name.trim();
    }

    /**
     * Validates domain readiness of a submitted incident without performing persistence.
     */
    public void submitIncident(Incident incident) {
        if (!hasRole(UserRole.REPORTER)) {
            throw new IllegalStateException("User does not hold the REPORTER role.");
        }
        if (incident == null) {
            throw new IllegalArgumentException("Incident cannot be null.");
        }
        if (incident.getIncidentType() == null || incident.getIncidentType().isBlank()) {
            throw new IllegalArgumentException("Incident type must be defined.");
        }
    }

    /**
     * Persisted incident queries are handled by IncidentService to respect UI -> Services -> DAO.
     */
    public List<Incident> viewOwnIncidents() {
        throw new UnsupportedOperationException(
                "Querying persisted incidents requires IncidentService (Model does not access DAO).");
    }
}
