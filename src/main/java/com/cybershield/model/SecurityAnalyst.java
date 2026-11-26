package com.cybershield.model;

import com.cybershield.enums.IncidentStatus;
import com.cybershield.enums.UserRole;
import java.time.LocalDateTime;

/**
 * Represents a security analyst responsible for analyzing and updating incidents.
 */
public class SecurityAnalyst extends SecurityStaff {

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
     * Validates an incident for analysis and transitions an OPEN incident to IN_PROGRESS.
     */
    public void analyzeIncident(Incident incident) {
        if (!hasRole(UserRole.SECURITY_ANALYST)) {
            throw new IllegalStateException("User does not hold the SECURITY_ANALYST role.");
        }
        if (incident == null) {
            throw new IllegalArgumentException("Incident cannot be null.");
        }
        incident.updateStatus(IncidentStatus.IN_PROGRESS);
    }

    /**
     * Persisted incident status updates by ID are handled by IncidentService.
     */
    public void updateIncidentStatus(int incidentId, IncidentStatus status) {
        if (!hasRole(UserRole.SECURITY_ANALYST)) {
            throw new IllegalStateException("User does not hold the SECURITY_ANALYST role.");
        }
        if (incidentId <= 0) {
            throw new IllegalArgumentException("Incident ID must be positive.");
        }
        if (status == null) {
            throw new IllegalArgumentException("Incident status cannot be null.");
        }
        throw new UnsupportedOperationException(
                "Updating persisted incidents by ID is handled by IncidentService.");
    }

    /**
     * Analysis report generation from persisted data is handled by the Services layer.
     */
    public String genAnalysisReport(int incidentId) {
        if (!hasRole(UserRole.SECURITY_ANALYST)) {
            throw new IllegalStateException("User does not hold the SECURITY_ANALYST role.");
        }
        if (incidentId <= 0) {
            throw new IllegalArgumentException("Incident ID must be positive.");
        }
        throw new UnsupportedOperationException(
                "Generating reports from persisted incidents is handled by the Services layer.");
    }
}
