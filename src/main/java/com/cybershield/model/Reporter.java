package com.cybershield.model;

import com.cybershield.enums.UserRole;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * Represents a user who submits and tracks cyber incident reports.
 */
public class Reporter extends User {

    private String organizationName;
    private final List<Incident> submittedIncidents = new ArrayList<>();

    public Reporter() {
        super(UserRole.REPORTER);
    }

    /**
     * Controlled hydration constructor for DAO ResultSet mapping and user creation.
     */
    public Reporter(int personId, String fullName, String email, String contactNumber,
                    String username, String passwordHash, boolean isActive,
                    LocalDateTime createdAt, LocalDateTime lastLoginAt,
                    String organizationName) {
        super(personId, fullName, email, contactNumber, username, passwordHash,
                UserRole.REPORTER, isActive, createdAt, lastLoginAt);
        setOrgName(organizationName);
    }

    public String getOrganizationName() {
        return organizationName;
    }

    private void setOrgName(String name) {
        if (name == null || name.isBlank()) {
            throw new IllegalArgumentException("Organization name cannot be null or blank.");
        }
        this.organizationName = name.trim();
    }

    /**
     * Validates domain readiness of a submitted incident and records it in this reporter's
     * in-memory domain collection without performing direct database operations.
     */
    public void submitIncident(Incident incident) {
        if (!hasRole(UserRole.REPORTER)) {
            throw new SecurityException("User does not hold the REPORTER role.");
        }
        if (!isActive()) {
            throw new SecurityException("Inactive reporter accounts cannot submit incidents.");
        }
        if (incident == null) {
            throw new IllegalArgumentException("Incident cannot be null.");
        }
        if (incident.getIncidentType() == null || incident.getIncidentType().isBlank()) {
            throw new IllegalArgumentException("Incident type must be defined.");
        }
        for (int i = 0; i < submittedIncidents.size(); i++) {
            Incident existing = submittedIncidents.get(i);
            if (incident.getIncidentId() > 0 && existing.getIncidentId() == incident.getIncidentId()) {
                submittedIncidents.set(i, incident);
                return;
            }
        }
        submittedIncidents.add(incident);
    }

    /**
     * Returns an unmodifiable view of incidents submitted in this reporter's domain context.
     */
    public List<Incident> viewOwnIncidents() {
        if (!hasRole(UserRole.REPORTER)) {
            throw new SecurityException("User does not hold the REPORTER role.");
        }
        return Collections.unmodifiableList(submittedIncidents);
    }
}
