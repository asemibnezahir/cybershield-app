package com.cybershield.model;

import com.cybershield.enums.IncidentStatus;
import com.cybershield.enums.UserRole;
import java.time.LocalDateTime;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Represents a security analyst responsible for analyzing and updating incidents.
 */
public class SecurityAnalyst extends SecurityStaff {

    private final Map<Integer, Incident> analyzedIncidents = new LinkedHashMap<>();

    public SecurityAnalyst(int personId, String fullName, String email, String contactNumber,
                           String username, String passwordHash, int staffId, String department) {
        super(personId, fullName, email, contactNumber, username, passwordHash,
                UserRole.SECURITY_ANALYST, staffId, department);
    }

    /**
     * Controlled hydration constructor for DAO ResultSet mapping.
     */
    public SecurityAnalyst(int personId, String fullName, String email, String contactNumber,
                           String username, String passwordHash, boolean isActive,
                           LocalDateTime createdAt, LocalDateTime lastLoginAt,
                           int staffId, String department) {
        super(personId, fullName, email, contactNumber, username, passwordHash,
                UserRole.SECURITY_ANALYST, isActive, createdAt, lastLoginAt, staffId, department);
    }

    /**
     * Validates an incident for analysis, transitions an OPEN incident to IN_PROGRESS,
     * and tracks it within the analyst's in-memory domain context.
     */
    public void analyzeIncident(Incident incident) {
        requireActiveAnalyst();
        if (incident == null) {
            throw new IllegalArgumentException("Incident cannot be null.");
        }
        if (incident.getStatus() == IncidentStatus.OPEN) {
            incident.updateStatus(IncidentStatus.IN_PROGRESS);
        }
        analyzedIncidents.put(incident.getIncidentId(), incident);
    }

    /**
     * Updates the status of an incident loaded into this analyst's domain context.
     */
    public void updateIncidentStatus(int incidentId, IncidentStatus status) {
        requireActiveAnalyst();
        if (incidentId <= 0) {
            throw new IllegalArgumentException("Incident ID must be positive.");
        }
        if (status == null) {
            throw new IllegalArgumentException("Incident status cannot be null.");
        }
        Incident target = analyzedIncidents.get(incidentId);
        if (target == null) {
            throw new IllegalArgumentException(
                    "Incident ID " + incidentId + " is not loaded in this analyst's domain context.");
        }
        target.updateStatus(status);
    }

    /**
     * Generates a structured threat analysis report for an incident in this analyst's domain context.
     */
    public String genAnalysisReport(int incidentId) {
        requireActiveAnalyst();
        if (incidentId <= 0) {
            throw new IllegalArgumentException("Incident ID must be positive.");
        }
        Incident target = analyzedIncidents.get(incidentId);
        if (target == null) {
            throw new IllegalArgumentException(
                    "Incident ID " + incidentId + " is not loaded in this analyst's domain context.");
        }
        return new StringBuilder()
                .append("CyberShield Threat Analysis Report").append(System.lineSeparator())
                .append("Analyst: ").append(getFullName()).append(" (").append(getDepartment()).append(")")
                .append(System.lineSeparator())
                .append("Incident ID: ").append(target.getIncidentId()).append(System.lineSeparator())
                .append("Title: ").append(target.getTitle()).append(System.lineSeparator())
                .append("Type: ").append(target.getIncidentType()).append(System.lineSeparator())
                .append("Status: ").append(target.getStatus()).append(System.lineSeparator())
                .append("Severity: ").append(target.getSeverity()).append(System.lineSeparator())
                .append("Risk Score: ").append(target.getRiskScore()).append("/100").append(System.lineSeparator())
                .append("Source Address: ").append(target.getSourceAddress() != null ? target.getSourceAddress() : "N/A")
                .append(System.lineSeparator())
                .append("Affected Asset: ").append(target.getAffectedAsset() != null ? target.getAffectedAsset() : "N/A")
                .toString();
    }

    private void requireActiveAnalyst() {
        if (!hasRole(UserRole.SECURITY_ANALYST)) {
            throw new SecurityException("User does not hold the SECURITY_ANALYST role.");
        }
        if (!isActive()) {
            throw new SecurityException("Inactive analyst accounts cannot analyze incidents.");
        }
    }
}
