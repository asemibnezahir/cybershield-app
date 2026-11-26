package com.cybershield.service;

import com.cybershield.dao.AuditLogDAO;
import com.cybershield.enums.UserRole;
import com.cybershield.model.AuditLog;
import com.cybershield.model.User;
import java.time.LocalDateTime;
import java.util.List;
import java.util.Locale;

/**
 * Service responsible for recording and role-checked querying of audit logs.
 */
public class AuditService {

    private final AuditLogDAO auditLogDAO;
    private AuthService authService;

    public AuditService() {
        this(new AuditLogDAO());
    }

    /**
     * Dependency-injection constructor sharing an existing AuditLogDAO.
     */
    public AuditService(AuditLogDAO auditLogDAO) {
        if (auditLogDAO == null) {
            throw new IllegalArgumentException("AuditLogDAO cannot be null.");
        }
        this.auditLogDAO = auditLogDAO;
    }

    /**
     * Attaches an AuthService session provider for zero-actor UML query overloads.
     */
    public void attachAuthService(AuthService authService) {
        this.authService = authService;
    }

    /**
     * Records an action performed by a user (or system action if user is null).
     */
    public void logAction(User user, String action, String details) {
        if (!validateLog(action, details)) {
            throw new IllegalArgumentException("Audit action cannot be null or blank.");
        }
        int userId = (user != null && user.getPersonId() > 0) ? user.getPersonId() : 0;
        AuditLog log = new AuditLog(0, userId, action.trim(), details != null ? details.trim() : null,
                LocalDateTime.now());
        log.recordAction();
        auditLogDAO.saveLog(log);
    }

    /**
     * UML-signature query enforcing ADMIN RBAC via authenticated session user.
     */
    public List<AuditLog> getAllAuditLogs() {
        return getAllAuditLogs(requireSessionUser());
    }

    /**
     * RBAC-enforced query returning all audit logs for an active ADMIN.
     */
    public List<AuditLog> getAllAuditLogs(User actingUser) {
        requireAdmin(actingUser);
        return auditLogDAO.findAllLogs();
    }

    /**
     * UML-signature query enforcing ADMIN RBAC via authenticated session user.
     */
    public List<AuditLog> getLogsByUser(int userId) {
        return getLogsByUser(requireSessionUser(), userId);
    }

    /**
     * RBAC-enforced query returning audit logs for a target user ID.
     */
    public List<AuditLog> getLogsByUser(User actingUser, int userId) {
        requireAdmin(actingUser);
        return auditLogDAO.findLogsByUser(userId);
    }

    /**
     * UML-signature query enforcing ADMIN RBAC via authenticated session user.
     */
    public List<AuditLog> getLogsByAction(String action) {
        return getLogsByAction(requireSessionUser(), action);
    }

    /**
     * RBAC-enforced query returning audit logs matching an action type.
     */
    public List<AuditLog> getLogsByAction(User actingUser, String action) {
        requireAdmin(actingUser);
        return auditLogDAO.findLogsByAction(action);
    }

    /**
     * Searches audit logs across action, details, and user ID for an active ADMIN.
     */
    public List<AuditLog> searchLogs(User actingUser, String keyword) {
        requireAdmin(actingUser);
        List<AuditLog> all = auditLogDAO.findAllLogs();
        if (keyword == null || keyword.isBlank()) {
            return all;
        }
        String term = keyword.trim().toLowerCase(Locale.ROOT);
        return all.stream()
                .filter(log -> containsIgnoreCase(log.getAction(), term)
                        || containsIgnoreCase(log.getDetails(), term)
                        || String.valueOf(log.getUserId()).contains(term))
                .toList();
    }

    private boolean validateLog(String action, String details) {
        return action != null && !action.isBlank();
    }

    private User requireSessionUser() {
        return authService != null ? authService.getCurrentUser() : null;
    }

    private static void requireAdmin(User actingUser) {
        if (actingUser == null || !actingUser.isActive()) {
            throw new SecurityException("Active authenticated user required.");
        }
        if (!actingUser.hasRole(UserRole.ADMIN)) {
            throw new SecurityException("Only ADMIN users may access audit logs.");
        }
    }

    private static boolean containsIgnoreCase(String value, String term) {
        return value != null && value.toLowerCase(Locale.ROOT).contains(term);
    }
}
