package com.cybershield.service;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.cybershield.dao.AuditLogDAO;
import com.cybershield.dao.DatabaseConnection;
import com.cybershield.dao.IncidentDAO;
import com.cybershield.dao.InvestigationDAO;
import com.cybershield.dao.UserDAO;
import com.cybershield.enums.IncidentStatus;
import com.cybershield.enums.Severity;
import com.cybershield.model.Admin;
import com.cybershield.model.AuditLog;
import com.cybershield.model.Incident;
import com.cybershield.model.Investigation;
import com.cybershield.model.MalwareIncident;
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

class IncidentAndInvestigationServiceTest {

    private DatabaseConnection dbConnection;
    private AuthService authService;
    private UserService userService;
    private IncidentService incidentService;
    private InvestigationService investigationService;
    private DashboardService dashboardService;
    private AuditService auditService;

    private Admin admin;
    private SecurityAnalyst analyst;
    private Reporter reporterA;
    private Reporter reporterB;

    @BeforeEach
    void setUp(@TempDir Path tempDir) {
        System.setProperty("cybershield.db.url", "jdbc:sqlite:" + tempDir.resolve("workflow.db").toAbsolutePath());
        dbConnection = new DatabaseConnection();
        wireServices();

        admin = new Admin(0, "Root Admin", "root@cybershield.local", "555-0001",
                "admin", "placeholder", true, LocalDateTime.now(), null, 1, "SecOps");
        authService.registerInitialAdmin(admin, "AdminSecret!2026");

        analyst = new SecurityAnalyst(0, "Alice Analyst", "alice@cybershield.local", "555-0002",
                "alice", "placeholder", 2, "SOC");
        reporterA = new Reporter(0, "Reporter A", "repa@org.local", "555-0003",
                "repa", "placeholder", true, LocalDateTime.now(), null, "Org A");
        reporterB = new Reporter(0, "Reporter B", "repb@org.local", "555-0004",
                "repb", "placeholder", true, LocalDateTime.now(), null, "Org B");

        userService.createUser(admin, analyst, "Analyst!2026");
        userService.createUser(admin, reporterA, "ReporterA!2026");
        userService.createUser(admin, reporterB, "ReporterB!2026");
    }

    private void wireServices() {
        Connection conn = dbConnection.getConnection();
        UserDAO userDAO = new UserDAO(conn);
        IncidentDAO incidentDAO = new IncidentDAO(conn);
        InvestigationDAO investigationDAO = new InvestigationDAO(conn);
        AuditLogDAO auditLogDAO = new AuditLogDAO(conn);

        auditService = new AuditService(auditLogDAO);
        authService = new AuthService(userDAO, new PasswordHasher(), auditService);
        userService = new UserService(userDAO, new PasswordHasher(), auditService, authService);
        incidentService = new IncidentService(incidentDAO, new RiskAnalyzer(), auditService, authService);
        investigationService = new InvestigationService(
                investigationDAO, incidentDAO, userDAO, auditService, authService);
        dashboardService = new DashboardService(incidentDAO, userDAO, authService);
    }

    @AfterEach
    void tearDown() {
        if (dbConnection != null) {
            dbConnection.closeConnection();
        }
        System.clearProperty("cybershield.db.url");
    }

    @Test
    void enforcesReporterOwnershipAndStaffIncidentManagement() {
        PhishingIncident incA = new PhishingIncident(0, "Urgent Password Phish",
                "Credential harvesting email targeting finance",
                IncidentStatus.OPEN, Severity.LOW, LocalDateTime.now(),
                "198.51.100.12", "Finance Mail Gateway", 0,
                "spoof@bad.example", "http://bad.example/login", "Verify Account");
        MalwareIncident incB = new MalwareIncident(0, "Critical Ransomware Breach",
                "Production database server encrypted",
                IncidentStatus.OPEN, Severity.LOW, LocalDateTime.now(),
                "10.20.30.40", "Production Database Server", 0,
                "LockBit", "Ransomware", "C:\\temp\\drop.exe");

        assertTrue(incidentService.reportIncident(reporterA, incA));
        assertTrue(incidentService.reportIncident(reporterB, incB));

        // RiskAnalyzer automatically evaluated scores & severities
        assertTrue(incA.getRiskScore() > 0);
        assertEquals(Severity.CRITICAL, incB.getSeverity());

        // Reporter A sees only own incident, denied Reporter B's incident
        List<Incident> repAIncidents = incidentService.getAllIncidents(reporterA);
        assertEquals(1, repAIncidents.size());
        assertEquals(incA.getIncidentId(), repAIncidents.get(0).getIncidentId());
        assertThrows(SecurityException.class, () -> incidentService.getIncidentById(reporterA, incB.getIncidentId()));
        assertThrows(SecurityException.class,
                () -> incidentService.getIncidentsByReporter(reporterA, reporterB.getPersonId()));

        // Reporter cannot update incidents
        assertThrows(SecurityException.class, () -> incidentService.updateIncident(reporterA, incA));
        assertThrows(SecurityException.class,
                () -> incidentService.updateIncidentStatus(reporterA, incA.getIncidentId(), IncidentStatus.CLOSED));

        // Analyst & Admin see all incidents and can search/filter by title and ID
        assertEquals(2, incidentService.getAllIncidents(analyst).size());
        assertEquals(2, incidentService.getAllIncidents(admin).size());
        assertEquals(1, incidentService.getIncidentsBySeverity(admin, Severity.CRITICAL).size());
        assertEquals(1, incidentService.searchIncidents(analyst, "Ransomware").size());
        assertEquals(1, incidentService.searchIncidentsByTitle(analyst, "phish").size());
        assertEquals(0, incidentService.searchIncidentsByTitle(reporterA, "Ransomware").size());
        assertEquals(1, incidentService.searchIncidentsById(analyst, incB.getIncidentId()).size());
        assertEquals(0, incidentService.searchIncidentsById(reporterA, incB.getIncidentId()).size());
        assertEquals(1, incidentService.searchIncidentsById(reporterA, incA.getIncidentId()).size());
        assertEquals(0, incidentService.searchIncidentsById(admin, 999999).size());
        assertThrows(IllegalArgumentException.class, () -> incidentService.searchIncidentsById(admin, 0));
        assertThrows(IllegalArgumentException.class, () -> incidentService.searchIncidentsById(admin, -2));

        // Dashboard stats respect role scope
        assertEquals(1, dashboardService.getTotalIncidents(reporterA));
        assertEquals(2, dashboardService.getTotalIncidents(admin));
        assertEquals(4, dashboardService.getTotalUsers(admin));
        assertThrows(SecurityException.class, () -> dashboardService.getTotalUsers(reporterA));
        Map<String, Integer> repSummary = dashboardService.getDashboardSummary(reporterA);
        assertEquals(1, repSummary.get("totalIncidents"));
        assertEquals(null, repSummary.get("totalUsers"));
    }

    @Test
    void investigationWorkflowUpdatesIncidentStatusAndPersistsAcrossRestart() {
        MalwareIncident malware = new MalwareIncident(0, "Workstation Malware",
                "Suspicious payload dropped on workstation",
                IncidentStatus.OPEN, Severity.LOW, LocalDateTime.now(),
                "10.0.0.88", "Workstation-12", 0, "AgentTesla", "Trojan", "C:\\Users\\Public\\a.exe");
        assertTrue(incidentService.reportIncident(reporterA, malware));

        // Reporter cannot start investigations
        assertThrows(SecurityException.class,
                () -> investigationService.startInvestigation(reporterA, malware.getIncidentId(), analyst.getPersonId()));

        // SecurityAnalyst cannot assign investigation to a different user
        assertThrows(SecurityException.class,
                () -> investigationService.startInvestigation(analyst, malware.getIncidentId(), admin.getPersonId()));

        // Analyst starts investigation -> incident moves OPEN -> IN_PROGRESS
        Investigation inv = investigationService.startInvestigation(
                analyst, malware.getIncidentId(), analyst.getPersonId());
        assertNotNull(inv);
        assertEquals(IncidentStatus.IN_PROGRESS,
                incidentService.getIncidentById(analyst, malware.getIncidentId()).getStatus());

        // Duplicate open investigation rejected
        assertThrows(IllegalStateException.class,
                () -> investigationService.startInvestigation(admin, malware.getIncidentId(), analyst.getPersonId()));

        // Findings, notes, and completion -> incident moves IN_PROGRESS -> RESOLVED
        investigationService.addFinding(analyst, inv.getInvestigationId(), "Confirmed trojan dropper hash");
        investigationService.addNote(admin, inv.getInvestigationId(), "Host isolated by SOC");
        assertTrue(investigationService.completeInvestigation(analyst, inv.getInvestigationId()));

        Incident resolved = incidentService.getIncidentById(admin, malware.getIncidentId());
        assertEquals(IncidentStatus.RESOLVED, resolved.getStatus());

        String report = investigationService.generateAnalysisReport(analyst, malware.getIncidentId());
        assertTrue(report.contains("Confirmed trojan dropper hash"));
        assertTrue(report.contains("Host isolated by SOC"));

        // Verify persistence after closing and reopening DB connection
        dbConnection.closeConnection();
        wireServices();

        Investigation reloadedInv = investigationService.getInvestigationByIncidentId(admin, malware.getIncidentId());
        assertNotNull(reloadedInv);
        assertNotNull(reloadedInv.getCompletedAt());
        assertEquals(Integer.valueOf(analyst.getPersonId()), reloadedInv.getCompletedByUserId());
        assertEquals("Confirmed trojan dropper hash", reloadedInv.getFindings());
        List<AuditLog> completionLogs = auditService.getLogsByAction(admin, "COMPLETE_INVESTIGATION");
        assertEquals(1, completionLogs.size());
        assertEquals(analyst.getPersonId(), completionLogs.get(0).getUserId());
        assertNotNull(completionLogs.get(0).getTimestamp());
        assertTrue(completionLogs.get(0).getDetails().contains("investigation ID " + inv.getInvestigationId()));
        assertTrue(completionLogs.get(0).getDetails().contains("incident ID " + malware.getIncidentId()));
    }

    @Test
    void completionHistoryEnforcesAdminOnlyAccessAndTracksActualCompleter() {
        MalwareIncident incident = new MalwareIncident(0, "Suspicious Binary",
                "Unknown executable quarantined", IncidentStatus.OPEN, Severity.MEDIUM, LocalDateTime.now(),
                "10.10.0.5", "AppServer-02", 0, "DropperX", "Trojan", "/opt/bin/x");
        assertTrue(incidentService.reportIncident(reporterA, incident));

        Investigation started = investigationService.startInvestigation(
                analyst, incident.getIncidentId(), analyst.getPersonId());
        assertTrue(investigationService.completeInvestigation(analyst, started.getInvestigationId()));

        // Only ADMIN may access completion history (direct actingUser + session-backed overloads)
        List<InvestigationService.CompletionRecord> adminHistory = investigationService.getCompletionHistory(admin);
        assertEquals(1, adminHistory.size());
        InvestigationService.CompletionRecord rec = adminHistory.get(0);
        assertEquals(started.getInvestigationId(), rec.investigationId());
        assertEquals(incident.getIncidentId(), rec.incidentId());
        assertEquals(analyst.getPersonId(), rec.startedByAnalystId());
        assertEquals(Integer.valueOf(analyst.getPersonId()), rec.completedByUserId());
        assertEquals(analyst.getFullName(), rec.completedByFullName());
        assertNotNull(rec.startedAt());
        assertNotNull(rec.completedAt());
        assertTrue(rec.finalStatus().contains("COMPLETED"));
        assertTrue(rec.finalStatus().contains("RESOLVED"));

        assertThrows(SecurityException.class, () -> investigationService.getCompletionHistory(analyst));
        assertThrows(SecurityException.class, () -> investigationService.getCompletionHistory(reporterA));
        assertThrows(SecurityException.class, () -> investigationService.getCompletionHistory(null));

        // Even session-backed zero-arg method rejects logged-in Analyst / Reporter
        assertNotNull(authService.login("alice", "Analyst!2026"));
        assertThrows(SecurityException.class, () -> investigationService.getCompletionHistory());
        authService.logout(analyst);

        assertNotNull(authService.login("repa", "ReporterA!2026"));
        assertThrows(SecurityException.class, () -> investigationService.getCompletionHistory());
        authService.logout(reporterA);

        assertNotNull(authService.login("admin", "AdminSecret!2026"));
        assertEquals(1, investigationService.getCompletionHistory().size());
        authService.logout(admin);
    }

    @Test
    void closedIncidentRestrictionsAndInvestigationTransactionRollback() {
        PhishingIncident closedTarget = new PhishingIncident(0, "Closed Case", "Old phishing link",
                IncidentStatus.OPEN, Severity.LOW, LocalDateTime.now(),
                "198.51.100.20", "Mail Gateway", 0, "x@bad.test", "http://bad.test", "Subj");
        assertTrue(incidentService.reportIncident(reporterA, closedTarget));
        assertTrue(incidentService.updateIncidentStatus(admin, closedTarget.getIncidentId(), IncidentStatus.CLOSED));

        // Cannot reopen CLOSED incident via updateIncidentStatus or updateIncident
        assertThrows(IllegalStateException.class,
                () -> incidentService.updateIncidentStatus(admin, closedTarget.getIncidentId(), IncidentStatus.OPEN));
        PhishingIncident reopenedAttempt = new PhishingIncident(
                closedTarget.getIncidentId(), "Closed Case", "Attempt reopen",
                IncidentStatus.IN_PROGRESS, Severity.LOW, closedTarget.getReportedAt(),
                "198.51.100.20", "Mail Gateway", 10, "x@bad.test", "http://bad.test", "Subj");
        assertThrows(IllegalStateException.class,
                () -> incidentService.updateIncident(admin, reopenedAttempt));
        assertThrows(IllegalStateException.class,
                () -> investigationService.startInvestigation(analyst, closedTarget.getIncidentId(), analyst.getPersonId()));

        // Verify atomic rollback when startInvestigation fails on incident status update
        MalwareIncident rollbackTarget = new MalwareIncident(0, "Rollback Target", "Test rollback",
                IncidentStatus.OPEN, Severity.LOW, LocalDateTime.now(),
                "10.0.0.77", "Server-X", 0, "Drop", "Trojan", "/tmp/x");
        assertTrue(incidentService.reportIncident(reporterA, rollbackTarget));

        Connection conn = dbConnection.getConnection();
        IncidentDAO failingUpdateIncidentDAO = new IncidentDAO(conn) {
            @Override
            public boolean updateIncident(Incident incident) {
                throw new IllegalStateException("Simulated failure during incident update");
            }
        };
        InvestigationDAO invDao = new InvestigationDAO(conn);
        UserDAO userDao = new UserDAO(conn);
        InvestigationService rollbackService = new InvestigationService(
                invDao, failingUpdateIncidentDAO, userDao, auditService, authService);

        assertThrows(IllegalStateException.class, () -> rollbackService.startInvestigation(
                analyst, rollbackTarget.getIncidentId(), analyst.getPersonId()));
        assertEquals(0, invDao.findAllInvestigations().size());
        assertEquals(IncidentStatus.OPEN,
                incidentService.getIncidentById(admin, rollbackTarget.getIncidentId()).getStatus());

        // Start normally, then verify atomic rollback on completeInvestigation failure
        Investigation started = investigationService.startInvestigation(
                analyst, rollbackTarget.getIncidentId(), analyst.getPersonId());
        assertThrows(IllegalStateException.class,
                () -> rollbackService.completeInvestigation(analyst, started.getInvestigationId()));
        Investigation afterFailedComplete = invDao.findInvestigationById(started.getInvestigationId());
        assertEquals(null, afterFailedComplete.getCompletedAt());
        assertEquals(IncidentStatus.IN_PROGRESS,
                incidentService.getIncidentById(admin, rollbackTarget.getIncidentId()).getStatus());
    }
}
