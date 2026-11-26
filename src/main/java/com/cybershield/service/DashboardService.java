package com.cybershield.service;

import com.cybershield.dao.DatabaseConnection;
import com.cybershield.dao.IncidentDAO;
import com.cybershield.dao.UserDAO;
import com.cybershield.enums.IncidentStatus;
import com.cybershield.enums.Severity;
import com.cybershield.enums.UserRole;
import com.cybershield.model.Incident;
import com.cybershield.model.User;
import java.sql.Connection;
import java.util.EnumMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Service aggregating dashboard statistics with role-scoped visibility.
 */
public class DashboardService {

    private final IncidentDAO incidentDAO;
    private final UserDAO userDAO;
    private final AuthService authService;

    private final Map<IncidentStatus, Integer> cachedStatusCounts = new EnumMap<>(IncidentStatus.class);
    private final Map<Severity, Integer> cachedSeverityCounts = new EnumMap<>(Severity.class);
    private int cachedTotalIncidents;
    private int cachedTotalUsers;

    public DashboardService() {
        Connection sharedConnection = new DatabaseConnection().getConnection();
        this.incidentDAO = new IncidentDAO(sharedConnection);
        this.userDAO = new UserDAO(sharedConnection);
        this.authService = null;
    }

    /**
     * Dependency-injection constructor sharing IncidentDAO and UserDAO.
     */
    public DashboardService(IncidentDAO incidentDAO, UserDAO userDAO) {
        this(incidentDAO, userDAO, null);
    }

    /**
     * Dependency-injection constructor including AuthService session lookup for UML calls.
     */
    public DashboardService(IncidentDAO incidentDAO, UserDAO userDAO, AuthService authService) {
        if (incidentDAO == null) {
            throw new IllegalArgumentException("IncidentDAO cannot be null.");
        }
        if (userDAO == null) {
            throw new IllegalArgumentException("UserDAO cannot be null.");
        }
        this.incidentDAO = incidentDAO;
        this.userDAO = userDAO;
        this.authService = authService;
    }

    /**
     * UML-signature getTotalIncidents enforcing active session authorization.
     */
    public int getTotalIncidents() {
        return getTotalIncidents(requireSessionUser());
    }

    /**
     * Returns total incidents visible to the acting user (own for REPORTER, all for staff).
     */
    public int getTotalIncidents(User actingUser) {
        requireActiveUser(actingUser);
        return loadScopedIncidents(actingUser).size();
    }

    /**
     * UML-signature getIncidentCountByStatus enforcing active session authorization.
     */
    public Map<IncidentStatus, Integer> getIncidentCountByStatus() {
        return getIncidentCountByStatus(requireSessionUser());
    }

    /**
     * Returns incident counts grouped by IncidentStatus for the acting user's scope.
     */
    public Map<IncidentStatus, Integer> getIncidentCountByStatus(User actingUser) {
        requireActiveUser(actingUser);
        return countByStatus(loadScopedIncidents(actingUser));
    }

    /**
     * UML-signature getIncidentCountBySeverity enforcing active session authorization.
     */
    public Map<Severity, Integer> getIncidentCountBySeverity() {
        return getIncidentCountBySeverity(requireSessionUser());
    }

    /**
     * Returns incident counts grouped by Severity for the acting user's scope.
     */
    public Map<Severity, Integer> getIncidentCountBySeverity(User actingUser) {
        requireActiveUser(actingUser);
        return countBySeverity(loadScopedIncidents(actingUser));
    }

    /**
     * UML-signature getTotalUsers enforcing ADMIN/SECURITY_ANALYST session authorization.
     */
    public int getTotalUsers() {
        return getTotalUsers(requireSessionUser());
    }

    /**
     * Returns total user count for ADMIN and SECURITY_ANALYST; denies REPORTER access.
     */
    public int getTotalUsers(User actingUser) {
        requireActiveUser(actingUser);
        if (actingUser.hasRole(UserRole.REPORTER)) {
            throw new SecurityException("Reporters are not authorized to view system user counts.");
        }
        return userDAO.findAllUsers().size();
    }

    /**
     * UML-signature getDashboardSummary enforcing active session authorization.
     */
    public Map<String, Integer> getDashboardSummary() {
        return getDashboardSummary(requireSessionUser());
    }

    /**
     * Computes a summary map of dashboard metrics in a single scoped pass over the database.
     */
    public Map<String, Integer> getDashboardSummary(User actingUser) {
        requireActiveUser(actingUser);
        calculateStatisticsFor(actingUser);

        Map<String, Integer> summary = new LinkedHashMap<>();
        summary.put("totalIncidents", cachedTotalIncidents);
        if (!actingUser.hasRole(UserRole.REPORTER)) {
            summary.put("totalUsers", cachedTotalUsers);
        }
        for (Map.Entry<IncidentStatus, Integer> entry : cachedStatusCounts.entrySet()) {
            summary.put("status." + entry.getKey().name(), entry.getValue());
        }
        for (Map.Entry<Severity, Integer> entry : cachedSeverityCounts.entrySet()) {
            summary.put("severity." + entry.getKey().name(), entry.getValue());
        }
        return summary;
    }

    private void calculateStatistics() {
        User sessionUser = requireSessionUser();
        if (sessionUser != null && sessionUser.isActive()) {
            calculateStatisticsFor(sessionUser);
        }
    }

    private void calculateStatisticsFor(User actingUser) {
        List<Incident> scoped = loadScopedIncidents(actingUser);
        this.cachedTotalIncidents = scoped.size();
        this.cachedStatusCounts.clear();
        this.cachedStatusCounts.putAll(countByStatus(scoped));
        this.cachedSeverityCounts.clear();
        this.cachedSeverityCounts.putAll(countBySeverity(scoped));
        this.cachedTotalUsers = actingUser.hasRole(UserRole.REPORTER) ? 0 : userDAO.findAllUsers().size();
    }

    private static Map<IncidentStatus, Integer> countByStatus(List<Incident> incidents) {
        Map<IncidentStatus, Integer> counts = new EnumMap<>(IncidentStatus.class);
        for (IncidentStatus status : IncidentStatus.values()) {
            counts.put(status, 0);
        }
        for (Incident incident : incidents) {
            counts.merge(incident.getStatus(), 1, Integer::sum);
        }
        return counts;
    }

    private static Map<Severity, Integer> countBySeverity(List<Incident> incidents) {
        Map<Severity, Integer> counts = new EnumMap<>(Severity.class);
        for (Severity severity : Severity.values()) {
            counts.put(severity, 0);
        }
        for (Incident incident : incidents) {
            counts.merge(incident.getSeverity(), 1, Integer::sum);
        }
        return counts;
    }

    private List<Incident> loadScopedIncidents(User actingUser) {
        if (actingUser.hasRole(UserRole.REPORTER)) {
            return incidentDAO.findByReporterId(actingUser.getPersonId());
        }
        return incidentDAO.findAllIncidents();
    }

    private User requireSessionUser() {
        return authService != null ? authService.getCurrentUser() : null;
    }

    private static void requireActiveUser(User actingUser) {
        if (actingUser == null || !actingUser.isActive()) {
            throw new SecurityException("Active authenticated user required.");
        }
    }
}
