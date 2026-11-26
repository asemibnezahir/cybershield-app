package com.cybershield.service;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.cybershield.dao.AuditLogDAO;
import com.cybershield.dao.DatabaseConnection;
import com.cybershield.dao.IncidentDAO;
import com.cybershield.dao.UserDAO;
import com.cybershield.enums.IncidentStatus;
import com.cybershield.enums.Severity;
import com.cybershield.model.Admin;
import com.cybershield.model.AuditLog;
import com.cybershield.model.PhishingIncident;
import com.cybershield.model.Reporter;
import com.cybershield.model.SecurityAnalyst;
import com.cybershield.security.PasswordHasher;
import java.nio.file.Path;
import java.sql.Connection;
import java.time.LocalDateTime;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class DashboardAndAuditServiceTest {

    private DatabaseConnection dbConnection;
    private AuthService authService;
    private UserService userService;
    private IncidentService incidentService;
    private DashboardService dashboardService;
    private AuditService auditService;

    private Admin admin;
    private SecurityAnalyst analyst;
    private Reporter reporter;

    @BeforeEach
    void setUp(@TempDir Path tempDir) {
        System.setProperty("cybershield.db.url", "jdbc:sqlite:" + tempDir.resolve("dash_audit.db").toAbsolutePath());
        dbConnection = new DatabaseConnection();
        Connection conn = dbConnection.getConnection();

        UserDAO userDAO = new UserDAO(conn);
        IncidentDAO incidentDAO = new IncidentDAO(conn);
        AuditLogDAO auditLogDAO = new AuditLogDAO(conn);
        PasswordHasher hasher = new PasswordHasher();

        auditService = new AuditService(auditLogDAO);
        authService = new AuthService(userDAO, hasher, auditService);
        userService = new UserService(userDAO, hasher, auditService, authService);
        incidentService = new IncidentService(incidentDAO, new RiskAnalyzer(), auditService, authService);
        dashboardService = new DashboardService(incidentDAO, userDAO, authService);

        admin = new Admin(0, "Root Admin", "root@cybershield.local", "555-0001",
                "admin", "placeholder", true, LocalDateTime.now(), null, 1, "SecOps");
        authService.registerInitialAdmin(admin, "AdminPass!2026");

        analyst = new SecurityAnalyst(0, "Alice SOC", "alice@cybershield.local", "555-0002",
                "alice", "placeholder", 2, "SOC");
        reporter = new Reporter(0, "Bob Rep", "bob@org.local", "555-0003",
                "bob", "placeholder", true, LocalDateTime.now(), null, "Org");
        userService.createUser(admin, analyst, "AnalystPass!2026");
        userService.createUser(admin, reporter, "ReporterPass!2026");
    }

    @AfterEach
    void tearDown() {
        if (dbConnection != null) {
            dbConnection.closeConnection();
        }
        System.clearProperty("cybershield.db.url");
    }

    @Test
    void emptyIncidentDashboardBehaviorAndReporterRestrictions() {
        // Empty incidents state
        assertEquals(0, dashboardService.getTotalIncidents(admin));
        Map<String, Integer> adminSummary = dashboardService.getDashboardSummary(admin);
        assertEquals(0, adminSummary.get("totalIncidents"));
        assertEquals(3, adminSummary.get("totalUsers"));
        for (IncidentStatus st : IncidentStatus.values()) {
            assertEquals(0, adminSummary.get("status." + st.name()));
        }
        for (Severity sev : Severity.values()) {
            assertEquals(0, adminSummary.get("severity." + sev.name()));
        }

        // Reporter restrictions on empty DB
        assertEquals(0, dashboardService.getTotalIncidents(reporter));
        assertThrows(SecurityException.class, () -> dashboardService.getTotalUsers(reporter));
        Map<String, Integer> reporterSummary = dashboardService.getDashboardSummary(reporter);
        assertFalse(reporterSummary.containsKey("totalUsers"));
        assertEquals(0, reporterSummary.get("totalIncidents"));

        // Submit incident as Admin and verify Reporter still sees 0 while Admin sees 1
        PhishingIncident adminInc = new PhishingIncident(0, "Admin Reported", "Test",
                IncidentStatus.OPEN, Severity.LOW, LocalDateTime.now(),
                "198.51.100.1", "Gateway", 0, "x@bad.test", "http://bad.test", "Subj");
        assertTrue(incidentService.reportIncident(admin, adminInc));
        assertEquals(1, dashboardService.getTotalIncidents(admin));
        assertEquals(0, dashboardService.getTotalIncidents(reporter));
    }

    @Test
    void auditServiceRoleRestrictionsAndKeywordSearch() {
        auditService.logAction(admin, "CUSTOM_POLICY_UPDATE", "Updated firewall baseline");
        auditService.logAction(reporter, "CUSTOM_NOTE", "Reporter test event");

        // ADMIN can query all, by user, by action, and search with null/blank/keyword
        List<AuditLog> all = auditService.getAllAuditLogs(admin);
        assertTrue(all.size() >= 2);
        assertEquals(all.size(), auditService.searchLogs(admin, null).size());
        assertEquals(all.size(), auditService.searchLogs(admin, "   ").size());

        List<AuditLog> byUser = auditService.getLogsByUser(admin, reporter.getPersonId());
        assertEquals(1, byUser.size());
        assertEquals("CUSTOM_NOTE", byUser.get(0).getAction());

        List<AuditLog> byAction = auditService.getLogsByAction(admin, "CUSTOM_POLICY_UPDATE");
        assertEquals(1, byAction.size());

        List<AuditLog> searchMatch = auditService.searchLogs(admin, "FIREWALL");
        assertEquals(1, searchMatch.size());
        assertEquals("CUSTOM_POLICY_UPDATE", searchMatch.get(0).getAction());

        // Non-ADMIN roles rejected on all AuditService query methods
        assertThrows(SecurityException.class, () -> auditService.getAllAuditLogs(analyst));
        assertThrows(SecurityException.class, () -> auditService.getLogsByUser(analyst, reporter.getPersonId()));
        assertThrows(SecurityException.class, () -> auditService.getLogsByAction(analyst, "LOGIN"));
        assertThrows(SecurityException.class, () -> auditService.searchLogs(analyst, "firewall"));

        assertThrows(SecurityException.class, () -> auditService.getAllAuditLogs(reporter));
        assertThrows(SecurityException.class, () -> auditService.getLogsByUser(reporter, reporter.getPersonId()));
        assertThrows(SecurityException.class, () -> auditService.getLogsByAction(reporter, "LOGIN"));
        assertThrows(SecurityException.class, () -> auditService.searchLogs(reporter, "firewall"));
    }
}
