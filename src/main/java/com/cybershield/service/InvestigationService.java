package com.cybershield.service;

import com.cybershield.dao.AuditLogDAO;
import com.cybershield.dao.DatabaseConnection;
import com.cybershield.dao.IncidentDAO;
import com.cybershield.dao.InvestigationDAO;
import com.cybershield.dao.UserDAO;
import com.cybershield.enums.IncidentStatus;
import com.cybershield.enums.UserRole;
import com.cybershield.model.Incident;
import com.cybershield.model.Investigation;
import com.cybershield.model.User;
import java.sql.Connection;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Service managing incident investigations, findings, notes, report generation, and atomic status transitions.
 */
public class InvestigationService {

    /**
     * Admin-only projection representing a completed investigation and its completer identity.
     */
    public record CompletionRecord(
            int investigationId,
            int incidentId,
            int startedByAnalystId,
            Integer completedByUserId,
            String completedByFullName,
            LocalDateTime startedAt,
            LocalDateTime completedAt,
            String finalStatus) {
    }

    private final InvestigationDAO investigationDAO;
    private final AuditService auditService;
    private final IncidentDAO incidentDAO;
    private final UserDAO userDAO;
    private final AuthService authService;

    public InvestigationService() {
        Connection sharedConnection = new DatabaseConnection().getConnection();
        this.investigationDAO = new InvestigationDAO(sharedConnection);
        this.incidentDAO = new IncidentDAO(sharedConnection);
        this.userDAO = new UserDAO(sharedConnection);
        this.auditService = new AuditService(new AuditLogDAO(sharedConnection));
        this.authService = null;
    }

    /**
     * Dependency-injection constructor sharing DAOs and AuditService.
     */
    public InvestigationService(InvestigationDAO investigationDAO, IncidentDAO incidentDAO,
                                UserDAO userDAO, AuditService auditService) {
        this(investigationDAO, incidentDAO, userDAO, auditService, null);
    }

    /**
     * Dependency-injection constructor including AuthService session lookup for UML calls.
     */
    public InvestigationService(InvestigationDAO investigationDAO, IncidentDAO incidentDAO,
                                UserDAO userDAO, AuditService auditService, AuthService authService) {
        if (investigationDAO == null) {
            throw new IllegalArgumentException("InvestigationDAO cannot be null.");
        }
        if (incidentDAO == null) {
            throw new IllegalArgumentException("IncidentDAO cannot be null.");
        }
        if (userDAO == null) {
            throw new IllegalArgumentException("UserDAO cannot be null.");
        }
        if (auditService == null) {
            throw new IllegalArgumentException("AuditService cannot be null.");
        }
        this.investigationDAO = investigationDAO;
        this.incidentDAO = incidentDAO;
        this.userDAO = userDAO;
        this.auditService = auditService;
        this.authService = authService;
    }

    /**
     * UML-signature startInvestigation enforcing active ADMIN/SECURITY_ANALYST session authorization.
     */
    public Investigation startInvestigation(int incidentId, int analystId) {
        return startInvestigation(requireSessionUser(), incidentId, analystId);
    }

    /**
     * Atomically creates a new investigation and transitions an OPEN incident to IN_PROGRESS.
     */
    public Investigation startInvestigation(User actingUser, int incidentId, int analystId) {
        requireStaff(actingUser);
        if (incidentId <= 0 || analystId <= 0) {
            throw new IllegalArgumentException("Incident ID and analyst ID must be positive.");
        }
        if (actingUser.hasRole(UserRole.SECURITY_ANALYST) && actingUser.getPersonId() != analystId) {
            throw new SecurityException("Security analysts may only start investigations assigned to themselves.");
        }

        Incident incident = incidentDAO.findIncidentById(incidentId);
        if (incident == null) {
            throw new IllegalArgumentException("Incident ID " + incidentId + " does not exist.");
        }
        if (incident.getStatus() == IncidentStatus.CLOSED) {
            throw new IllegalStateException("Cannot investigate a closed incident.");
        }

        User assignee = userDAO.findUserById(analystId);
        if (assignee == null || !assignee.isActive()) {
            throw new IllegalArgumentException("Assigned analyst ID " + analystId + " does not exist or is inactive.");
        }
        if (!assignee.hasRole(UserRole.SECURITY_ANALYST) && !assignee.hasRole(UserRole.ADMIN)) {
            throw new IllegalArgumentException("Assigned user must hold SECURITY_ANALYST or ADMIN role.");
        }

        Investigation existing = investigationDAO.findByIncidentId(incidentId);
        if (existing != null && existing.getCompletedAt() == null) {
            throw new IllegalStateException("Incident ID " + incidentId + " already has an active investigation.");
        }

        return DatabaseConnection.executeInTransaction(investigationDAO.getConnection(), () -> {
            Investigation investigation = new Investigation(
                    0, incidentId, analystId, "", "", LocalDateTime.now(), null);
            if (!investigationDAO.saveInvestigation(investigation)) {
                throw new IllegalStateException("Failed to persist investigation.");
            }

            if (incident.getStatus() == IncidentStatus.OPEN) {
                incident.updateStatus(IncidentStatus.IN_PROGRESS);
                if (!incidentDAO.updateIncident(incident)) {
                    throw new IllegalStateException("Failed to transition incident ID " + incidentId + " to IN_PROGRESS.");
                }
            }

            auditService.logAction(actingUser, "START_INVESTIGATION",
                    "Started investigation ID " + investigation.getInvestigationId()
                            + " for incident ID " + incidentId + " (analystId=" + analystId + ")");
            return investigation;
        });
    }

    /**
     * UML-signature addFinding enforcing active ADMIN/SECURITY_ANALYST session authorization.
     */
    public void addFinding(int investigationId, String finding) {
        addFinding(requireSessionUser(), investigationId, finding);
    }

    /**
     * Updates findings on an open investigation (ADMIN or SECURITY_ANALYST only).
     */
    public void addFinding(User actingUser, int investigationId, String finding) {
        requireStaff(actingUser);
        if (!validateInvestigation(investigationId)) {
            throw new IllegalArgumentException("Investigation ID " + investigationId + " does not exist.");
        }
        Investigation inv = investigationDAO.findInvestigationById(investigationId);
        inv.updateFindings(finding);
        investigationDAO.updateInvestigation(inv);

        auditService.logAction(actingUser, "ADD_FINDING",
                "Updated findings for investigation ID " + investigationId);
    }

    /**
     * Appends an investigation note to an open investigation (ADMIN or SECURITY_ANALYST only).
     */
    public void addNote(User actingUser, int investigationId, String note) {
        requireStaff(actingUser);
        if (!validateInvestigation(investigationId)) {
            throw new IllegalArgumentException("Investigation ID " + investigationId + " does not exist.");
        }
        Investigation inv = investigationDAO.findInvestigationById(investigationId);
        inv.addNote(note);
        investigationDAO.updateInvestigation(inv);

        auditService.logAction(actingUser, "ADD_INVESTIGATION_NOTE",
                "Added note to investigation ID " + investigationId);
    }

    /**
     * UML-signature completeInvestigation enforcing active ADMIN/SECURITY_ANALYST session authorization.
     */
    public boolean completeInvestigation(int investigationId) {
        return completeInvestigation(requireSessionUser(), investigationId);
    }

    /**
     * Atomically completes an open investigation and resolves the linked incident.
     */
    public boolean completeInvestigation(User actingUser, int investigationId) {
        requireStaff(actingUser);
        if (!validateInvestigation(investigationId)) {
            throw new IllegalArgumentException("Investigation ID " + investigationId + " does not exist.");
        }

        return DatabaseConnection.executeInTransaction(investigationDAO.getConnection(), () -> {
            Investigation inv = investigationDAO.findInvestigationById(investigationId);
            inv.completeInvestigation(actingUser.getPersonId());
            if (!investigationDAO.updateInvestigation(inv)) {
                return false;
            }

            Incident linked = incidentDAO.findIncidentById(inv.getIncidentId());
            if (linked == null) {
                throw new IllegalStateException("Linked incident ID " + inv.getIncidentId() + " not found.");
            }
            if (linked.getStatus() != IncidentStatus.CLOSED) {
                linked.updateStatus(IncidentStatus.RESOLVED);
                if (!incidentDAO.updateIncident(linked)) {
                    throw new IllegalStateException(
                            "Failed to transition linked incident ID " + linked.getIncidentId() + " to RESOLVED.");
                }
            }

            auditService.logAction(actingUser, "COMPLETE_INVESTIGATION",
                    "Completed investigation ID " + investigationId + " for incident ID " + inv.getIncidentId()
                            + " by user ID " + actingUser.getPersonId() + " (" + actingUser.getFullName() + ")");
            return true;
        });
    }

    /**
     * UML-signature getInvestigationById enforcing active ADMIN/SECURITY_ANALYST session authorization.
     */
    public Investigation getInvestigationById(int id) {
        return getInvestigationById(requireSessionUser(), id);
    }

    /**
     * Retrieves an investigation by ID (ADMIN or SECURITY_ANALYST only).
     */
    public Investigation getInvestigationById(User actingUser, int id) {
        requireStaff(actingUser);
        if (id <= 0) {
            throw new IllegalArgumentException("Investigation ID must be positive.");
        }
        return investigationDAO.findInvestigationById(id);
    }

    /**
     * Retrieves the latest investigation for an incident ID (ADMIN or SECURITY_ANALYST only).
     */
    public Investigation getInvestigationByIncidentId(User actingUser, int incidentId) {
        requireStaff(actingUser);
        if (incidentId <= 0) {
            throw new IllegalArgumentException("Incident ID must be positive.");
        }
        return investigationDAO.findByIncidentId(incidentId);
    }

    /**
     * Retrieves all investigations (ADMIN or SECURITY_ANALYST only).
     */
    public List<Investigation> getAllInvestigations(User actingUser) {
        requireStaff(actingUser);
        return investigationDAO.findAllInvestigations();
    }

    /**
     * Session-backed query returning investigation completion history records (ADMIN only).
     */
    public List<CompletionRecord> getCompletionHistory() {
        return getCompletionHistory(requireSessionUser());
    }

    /**
     * Returns investigation completion audit history with completer user attribution (ADMIN only).
     */
    public List<CompletionRecord> getCompletionHistory(User actingUser) {
        requireAdmin(actingUser);
        List<Investigation> completed = investigationDAO.findCompletedInvestigations();
        Map<Integer, String> userNamesById = new HashMap<>();
        List<CompletionRecord> records = new ArrayList<>(completed.size());
        for (Investigation inv : completed) {
            Integer completerId = inv.getCompletedByUserId();
            String completerName = "-";
            if (completerId != null) {
                completerName = userNamesById.computeIfAbsent(completerId, id -> {
                    User completer = userDAO.findUserById(id);
                    return completer != null ? completer.getFullName() : "User #" + id;
                });
            }
            Incident linked = incidentDAO.findIncidentById(inv.getIncidentId());
            String finalStatus = linked != null
                    ? inv.getStatus() + " (" + linked.getStatus() + ")"
                    : inv.getStatus();
            records.add(new CompletionRecord(
                    inv.getInvestigationId(),
                    inv.getIncidentId(),
                    inv.getAnalystId(),
                    completerId,
                    completerName,
                    inv.getStartedAt(),
                    inv.getCompletedAt(),
                    finalStatus));
        }
        return List.copyOf(records);
    }

    /**
     * Generates a formatted threat and investigation analysis report for an incident.
     */
    public String generateAnalysisReport(User actingUser, int incidentId) {
        requireStaff(actingUser);
        if (incidentId <= 0) {
            throw new IllegalArgumentException("Incident ID must be positive.");
        }
        Incident incident = incidentDAO.findIncidentById(incidentId);
        if (incident == null) {
            throw new IllegalArgumentException("Incident ID " + incidentId + " does not exist.");
        }
        Investigation inv = investigationDAO.findByIncidentId(incidentId);

        StringBuilder report = new StringBuilder();
        report.append("=== CyberShield Incident & Investigation Report ===").append(System.lineSeparator());
        report.append("Incident ID: ").append(incident.getIncidentId()).append(System.lineSeparator());
        report.append("Title: ").append(incident.getTitle()).append(System.lineSeparator());
        report.append("Type: ").append(incident.getIncidentType()).append(System.lineSeparator());
        report.append("Status: ").append(incident.getStatus()).append(System.lineSeparator());
        report.append("Severity: ").append(incident.getSeverity()).append(System.lineSeparator());
        report.append("Risk Score: ").append(incident.getRiskScore()).append("/100").append(System.lineSeparator());
        report.append("Source Address: ")
                .append(incident.getSourceAddress() != null ? incident.getSourceAddress() : "N/A")
                .append(System.lineSeparator());
        report.append("Affected Asset: ")
                .append(incident.getAffectedAsset() != null ? incident.getAffectedAsset() : "N/A")
                .append(System.lineSeparator());

        if (inv != null) {
            User analyst = userDAO.findUserById(inv.getAnalystId());
            report.append("--- Investigation Details ---").append(System.lineSeparator());
            report.append("Investigation ID: ").append(inv.getInvestigationId()).append(System.lineSeparator());
            report.append("Assigned Analyst: ")
                    .append(analyst != null ? analyst.getFullName() : "User #" + inv.getAnalystId())
                    .append(System.lineSeparator());
            report.append("Started At: ").append(inv.getStartedAt()).append(System.lineSeparator());
            report.append("Completed At: ")
                    .append(inv.getCompletedAt() != null ? inv.getCompletedAt() : "In Progress")
                    .append(System.lineSeparator());
            report.append("Findings: ")
                    .append(inv.getFindings() != null && !inv.getFindings().isBlank() ? inv.getFindings() : "None yet")
                    .append(System.lineSeparator());
            report.append("Notes: ")
                    .append(inv.getNotes() != null && !inv.getNotes().isBlank() ? inv.getNotes() : "None")
                    .append(System.lineSeparator());
        } else {
            report.append("Investigation: Not started").append(System.lineSeparator());
        }
        return report.toString();
    }

    private boolean validateInvestigation(int id) {
        return id > 0 && investigationDAO.findInvestigationById(id) != null;
    }

    private User requireSessionUser() {
        return authService != null ? authService.getCurrentUser() : null;
    }

    private static void requireStaff(User actingUser) {
        if (actingUser == null || !actingUser.isActive()) {
            throw new SecurityException("Active authenticated user required.");
        }
        if (!actingUser.hasRole(UserRole.ADMIN) && !actingUser.hasRole(UserRole.SECURITY_ANALYST)) {
            throw new SecurityException("Only ADMIN or SECURITY_ANALYST may manage investigations.");
        }
    }

    private static void requireAdmin(User actingUser) {
        if (actingUser == null || !actingUser.isActive()) {
            throw new SecurityException("Active authenticated user required.");
        }
        if (!actingUser.hasRole(UserRole.ADMIN)) {
            throw new SecurityException("Only ADMIN users may view investigation completion history.");
        }
    }
}
