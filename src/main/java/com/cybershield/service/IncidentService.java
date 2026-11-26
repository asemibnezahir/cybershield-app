package com.cybershield.service;

import com.cybershield.dao.AuditLogDAO;
import com.cybershield.dao.DatabaseConnection;
import com.cybershield.dao.IncidentDAO;
import com.cybershield.enums.IncidentStatus;
import com.cybershield.enums.Severity;
import com.cybershield.enums.UserRole;
import com.cybershield.model.Incident;
import com.cybershield.model.Reporter;
import com.cybershield.model.User;
import java.sql.Connection;
import java.util.List;
import java.util.Locale;

/**
 * Service handling incident submission, automatic risk evaluation, RBAC filtering, and Option A ownership.
 */
public class IncidentService {

    private final IncidentDAO incidentDAO;
    private final RiskAnalyzer riskAnalyzer;
    private final AuditService auditService;
    private final AuthService authService;

    public IncidentService() {
        Connection sharedConnection = new DatabaseConnection().getConnection();
        this.incidentDAO = new IncidentDAO(sharedConnection);
        this.riskAnalyzer = new RiskAnalyzer();
        this.auditService = new AuditService(new AuditLogDAO(sharedConnection));
        this.authService = null;
    }

    /**
     * Dependency-injection constructor sharing DAO, RiskAnalyzer, and AuditService.
     */
    public IncidentService(IncidentDAO incidentDAO, RiskAnalyzer riskAnalyzer, AuditService auditService) {
        this(incidentDAO, riskAnalyzer, auditService, null);
    }

    /**
     * Dependency-injection constructor including AuthService session lookup for UML calls.
     */
    public IncidentService(IncidentDAO incidentDAO, RiskAnalyzer riskAnalyzer,
                           AuditService auditService, AuthService authService) {
        if (incidentDAO == null) {
            throw new IllegalArgumentException("IncidentDAO cannot be null.");
        }
        if (riskAnalyzer == null) {
            throw new IllegalArgumentException("RiskAnalyzer cannot be null.");
        }
        if (auditService == null) {
            throw new IllegalArgumentException("AuditService cannot be null.");
        }
        this.incidentDAO = incidentDAO;
        this.riskAnalyzer = riskAnalyzer;
        this.auditService = auditService;
        this.authService = authService;
    }

    /**
     * UML-signature reportIncident enforcing active session authorization.
     */
    public boolean reportIncident(Incident incident) {
        return reportIncident(requireSessionUser(), incident);
    }

    /**
     * Submits a new incident, evaluates its risk score and severity, and records Option A ownership.
     */
    public boolean reportIncident(User actingUser, Incident incident) {
        requireActiveUser(actingUser);
        if (!validateIncident(incident)) {
            throw new IllegalArgumentException("Invalid incident details provided.");
        }

        int score = riskAnalyzer.calculateRiskScore(incident);
        Severity severity = riskAnalyzer.determineSeverity(score);
        incident.updateRiskScore(score);
        incident.updateSeverity(severity);

        if (actingUser instanceof Reporter reporter) {
            reporter.submitIncident(incident);
        }

        boolean saved = incidentDAO.saveIncident(incident, actingUser.getPersonId());
        if (saved) {
            auditService.logAction(actingUser, "REPORT_INCIDENT",
                    "Reported " + incident.getIncidentType() + " incident ID " + incident.getIncidentId()
                            + " (score=" + score + ", severity=" + severity + ")");
        }
        return saved;
    }

    /**
     * UML-signature updateIncident enforcing ADMIN or SECURITY_ANALYST session authorization.
     */
    public boolean updateIncident(Incident incident) {
        return updateIncident(requireSessionUser(), incident);
    }

    /**
     * Updates an existing incident (ADMIN or SECURITY_ANALYST only), recalculating risk score & severity.
     */
    public boolean updateIncident(User actingUser, Incident incident) {
        requireStaff(actingUser);
        if (!validateIncident(incident) || incident.getIncidentId() <= 0) {
            throw new IllegalArgumentException("Valid persisted incident is required for update.");
        }
        Incident existing = incidentDAO.findIncidentById(incident.getIncidentId());
        if (existing == null) {
            throw new IllegalArgumentException("Incident ID " + incident.getIncidentId() + " does not exist.");
        }
        if (existing.getStatus() == IncidentStatus.CLOSED && incident.getStatus() != IncidentStatus.CLOSED) {
            throw new IllegalStateException("Closed incidents cannot transition back to an active status.");
        }

        int score = riskAnalyzer.calculateRiskScore(incident);
        Severity severity = riskAnalyzer.determineSeverity(score);
        incident.updateRiskScore(score);
        incident.updateSeverity(severity);

        boolean updated = incidentDAO.updateIncident(incident);
        if (updated) {
            auditService.logAction(actingUser, "UPDATE_INCIDENT",
                    "Updated incident ID " + incident.getIncidentId()
                            + " (status=" + incident.getStatus() + ", severity=" + severity + ")");
        }
        return updated;
    }

    /**
     * Updates only the lifecycle status of an incident (ADMIN or SECURITY_ANALYST only).
     */
    public boolean updateIncidentStatus(User actingUser, int incidentId, IncidentStatus newStatus) {
        requireStaff(actingUser);
        if (incidentId <= 0) {
            throw new IllegalArgumentException("Incident ID must be positive.");
        }
        if (newStatus == null) {
            throw new IllegalArgumentException("Incident status cannot be null.");
        }
        Incident existing = incidentDAO.findIncidentById(incidentId);
        if (existing == null) {
            throw new IllegalArgumentException("Incident ID " + incidentId + " does not exist.");
        }
        existing.updateStatus(newStatus);
        boolean updated = incidentDAO.updateIncident(existing);
        if (updated) {
            auditService.logAction(actingUser, "UPDATE_INCIDENT_STATUS",
                    "Incident ID " + incidentId + " status changed to " + newStatus);
        }
        return updated;
    }

    /**
     * UML-signature getIncidentById enforcing active session RBAC and ownership.
     */
    public Incident getIncidentById(int id) {
        return getIncidentById(requireSessionUser(), id);
    }

    /**
     * Retrieves an incident by ID, restricting REPORTER users to incidents they reported.
     */
    public Incident getIncidentById(User actingUser, int id) {
        requireActiveUser(actingUser);
        if (id <= 0) {
            throw new IllegalArgumentException("Incident ID must be positive.");
        }
        Incident found = incidentDAO.findIncidentById(id);
        if (found == null) {
            return null;
        }
        if (actingUser.hasRole(UserRole.REPORTER)) {
            boolean ownsIncident = incidentDAO.findByReporterId(actingUser.getPersonId()).stream()
                    .anyMatch(inc -> inc.getIncidentId() == id);
            if (!ownsIncident) {
                throw new SecurityException("Reporters may only access their own incidents.");
            }
        }
        return found;
    }

    /**
     * UML-signature getAllIncidents enforcing active session RBAC and ownership.
     */
    public List<Incident> getAllIncidents() {
        return getAllIncidents(requireSessionUser());
    }

    /**
     * Returns all incidents for ADMIN/SECURITY_ANALYST, or only owned incidents for REPORTER.
     */
    public List<Incident> getAllIncidents(User actingUser) {
        requireActiveUser(actingUser);
        if (actingUser.hasRole(UserRole.REPORTER)) {
            return incidentDAO.findByReporterId(actingUser.getPersonId());
        }
        return incidentDAO.findAllIncidents();
    }

    /**
     * UML-signature getIncidentsBySeverity enforcing active session RBAC and ownership.
     */
    public List<Incident> getIncidentsBySeverity(Severity severity) {
        return getIncidentsBySeverity(requireSessionUser(), severity);
    }

    /**
     * Returns incidents matching severity, scoped to owned incidents for REPORTER.
     */
    public List<Incident> getIncidentsBySeverity(User actingUser, Severity severity) {
        requireActiveUser(actingUser);
        if (severity == null) {
            throw new IllegalArgumentException("Severity cannot be null.");
        }
        if (actingUser.hasRole(UserRole.REPORTER)) {
            return incidentDAO.findByReporterId(actingUser.getPersonId()).stream()
                    .filter(inc -> inc.getSeverity() == severity)
                    .toList();
        }
        return incidentDAO.findBySeverity(severity);
    }

    /**
     * Returns incidents matching status, scoped to owned incidents for REPORTER.
     */
    public List<Incident> getIncidentsByStatus(User actingUser, IncidentStatus status) {
        requireActiveUser(actingUser);
        if (status == null) {
            throw new IllegalArgumentException("Incident status cannot be null.");
        }
        if (actingUser.hasRole(UserRole.REPORTER)) {
            return incidentDAO.findByReporterId(actingUser.getPersonId()).stream()
                    .filter(inc -> inc.getStatus() == status)
                    .toList();
        }
        return incidentDAO.findByStatus(status);
    }

    /**
     * Returns incidents submitted by the specified reporter ID (Option A ownership).
     */
    public List<Incident> getIncidentsByReporter(User actingUser, int reporterId) {
        requireActiveUser(actingUser);
        if (reporterId <= 0) {
            throw new IllegalArgumentException("Reporter ID must be positive.");
        }
        if (actingUser.hasRole(UserRole.REPORTER) && actingUser.getPersonId() != reporterId) {
            throw new SecurityException("Reporters may only view their own incidents.");
        }
        return incidentDAO.findByReporterId(reporterId);
    }

    /**
     * Searches accessible incidents across title, description, type, source address, and affected asset.
     */
    public List<Incident> searchIncidents(User actingUser, String keyword) {
        List<Incident> accessible = getAllIncidents(actingUser);
        if (keyword == null || keyword.isBlank()) {
            return accessible;
        }
        String term = keyword.trim().toLowerCase(Locale.ROOT);
        return accessible.stream()
                .filter(inc -> containsIgnoreCase(inc.getTitle(), term)
                        || containsIgnoreCase(inc.getDescription(), term)
                        || containsIgnoreCase(inc.getIncidentType(), term)
                        || containsIgnoreCase(inc.getSourceAddress(), term)
                        || containsIgnoreCase(inc.getAffectedAsset(), term))
                .toList();
    }

    /**
     * Searches accessible incidents by case-insensitive partial title match through IncidentDAO.
     */
    public List<Incident> searchIncidentsByTitle(String titleQuery) {
        return searchIncidentsByTitle(requireSessionUser(), titleQuery);
    }

    /**
     * Searches accessible incidents by case-insensitive partial title match through IncidentDAO.
     */
    public List<Incident> searchIncidentsByTitle(User actingUser, String titleQuery) {
        requireActiveUser(actingUser);
        if (actingUser.hasRole(UserRole.REPORTER)) {
            return incidentDAO.findByTitleContainingAndReporterId(titleQuery, actingUser.getPersonId());
        }
        return incidentDAO.findByTitleContaining(titleQuery);
    }

    /**
     * Searches accessible incidents for an exact numeric incident ID while preserving RBAC ownership.
     */
    public List<Incident> searchIncidentsById(int incidentId) {
        return searchIncidentsById(requireSessionUser(), incidentId);
    }

    /**
     * Searches accessible incidents for an exact numeric incident ID while preserving RBAC ownership.
     */
    public List<Incident> searchIncidentsById(User actingUser, int incidentId) {
        requireActiveUser(actingUser);
        if (incidentId <= 0) {
            throw new IllegalArgumentException("Incident ID must be a positive integer.");
        }
        Incident found = incidentDAO.findIncidentById(incidentId);
        if (found == null) {
            return List.of();
        }
        if (actingUser.hasRole(UserRole.REPORTER)) {
            boolean ownsIncident = incidentDAO.findByReporterId(actingUser.getPersonId()).stream()
                    .anyMatch(inc -> inc.getIncidentId() == incidentId);
            if (!ownsIncident) {
                return List.of();
            }
        }
        return List.of(found);
    }

    private boolean validateIncident(Incident incident) {
        return incident != null
                && incident.getTitle() != null && !incident.getTitle().isBlank()
                && incident.getDescription() != null && !incident.getDescription().isBlank()
                && incident.getIncidentType() != null && !incident.getIncidentType().isBlank();
    }

    private User requireSessionUser() {
        return authService != null ? authService.getCurrentUser() : null;
    }

    private static void requireActiveUser(User actingUser) {
        if (actingUser == null || !actingUser.isActive()) {
            throw new SecurityException("Active authenticated user required.");
        }
    }

    private static void requireStaff(User actingUser) {
        requireActiveUser(actingUser);
        if (!actingUser.hasRole(UserRole.ADMIN) && !actingUser.hasRole(UserRole.SECURITY_ANALYST)) {
            throw new SecurityException("Only ADMIN or SECURITY_ANALYST may modify incidents.");
        }
    }

    private static boolean containsIgnoreCase(String value, String term) {
        return value != null && value.toLowerCase(Locale.ROOT).contains(term);
    }
}
