package com.cybershield.ui;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.cybershield.dao.AuditLogDAO;
import com.cybershield.dao.DatabaseConnection;
import com.cybershield.dao.IncidentDAO;
import com.cybershield.dao.InvestigationDAO;
import com.cybershield.dao.UserDAO;
import com.cybershield.enums.IncidentStatus;
import com.cybershield.model.Admin;
import com.cybershield.model.Incident;
import com.cybershield.model.Reporter;
import com.cybershield.model.SecurityAnalyst;
import com.cybershield.security.PasswordHasher;
import com.cybershield.service.AuditService;
import com.cybershield.service.AuthService;
import com.cybershield.service.DashboardService;
import com.cybershield.service.IncidentService;
import com.cybershield.service.InvestigationService;
import com.cybershield.service.RiskAnalyzer;
import com.cybershield.service.UserService;
import java.awt.Window;
import java.nio.file.Path;
import java.sql.Connection;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;
import javax.swing.SwingUtilities;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class SwingUITest {

    private DatabaseConnection dbConnection;
    private AuthService authService;
    private UserService userService;
    private IncidentService incidentService;
    private InvestigationService investigationService;
    private DashboardService dashboardService;
    private AuditService auditService;

    @BeforeEach
    void setUp(@TempDir Path tempDir) {
        System.setProperty("cybershield.db.url", "jdbc:sqlite:" + tempDir.resolve("ui_e2e.db").toAbsolutePath());
        dbConnection = new DatabaseConnection();
        initContext();
    }

    private void initContext() {
        Connection conn = dbConnection.getConnection();
        UserDAO userDAO = new UserDAO(conn);
        IncidentDAO incidentDAO = new IncidentDAO(conn);
        InvestigationDAO investigationDAO = new InvestigationDAO(conn);
        AuditLogDAO auditLogDAO = new AuditLogDAO(conn);
        PasswordHasher hasher = new PasswordHasher();

        auditService = new AuditService(auditLogDAO);
        authService = new AuthService(userDAO, hasher, auditService);
        userService = new UserService(userDAO, hasher, auditService, authService);
        incidentService = new IncidentService(incidentDAO, new RiskAnalyzer(), auditService, authService);
        investigationService = new InvestigationService(
                investigationDAO, incidentDAO, userDAO, auditService, authService);
        dashboardService = new DashboardService(incidentDAO, userDAO, authService);
    }

    @AfterEach
    void tearDown() throws Exception {
        SwingUtilities.invokeAndWait(() -> {
            for (Window w : Window.getWindows()) {
                w.dispose();
            }
        });
        if (dbConnection != null) {
            dbConnection.closeConnection();
        }
        System.clearProperty("cybershield.db.url");
    }

    @Test
    void loginFirstRunStateAuthenticationAndLogoutLifecycle() throws Exception {
        AtomicReference<LoginFrame> loginRef = new AtomicReference<>();
        SwingUtilities.invokeAndWait(() -> {
            LoginFrame frame = new LoginFrame(dbConnection, authService, userService,
                    incidentService, investigationService, dashboardService, auditService);
            frame.setDialogsEnabled(false);
            loginRef.set(frame);
        });

        // Initially 0 admins -> first-run prompt visible
        assertTrue(loginRef.get().getStatusBannerText().contains("First-run setup"));

        // Register initial admin safely and test failed + successful login
        Admin admin = new Admin(0, "Root Admin", "root@cybershield.local", "555-0001",
                "admin1", "placeholder", true, LocalDateTime.now(), null, 1, "SecOps");
        assertTrue(authService.registerInitialAdmin(admin, "AdminPass!2026"));

        SwingUtilities.invokeAndWait(() -> {
            LoginFrame frame = loginRef.get();
            frame.setLoginInputs("admin1", "WrongPass!");
            frame.handleLogin();
            assertEquals(0, frame.getPasswordFieldLength());
            assertTrue(frame.getStatusBannerText().contains("Invalid username or password"));
            assertNull(frame.getActiveDashboardFrame());

            frame.setLoginInputs("admin1", "AdminPass!2026");
            frame.handleLogin();
            assertNotNull(frame.getActiveDashboardFrame());
            assertTrue(frame.getActiveDashboardFrame().hasNavButton(DashboardFrame.PANEL_USERS));
            assertTrue(frame.getActiveDashboardFrame().hasNavButton(DashboardFrame.PANEL_AUDIT));
            assertTrue(frame.getActiveDashboardFrame().hasNavButton(DashboardFrame.PANEL_INVESTIGATIONS));

            frame.getActiveDashboardFrame().handleLogout();
            assertNull(authService.getCurrentUser());
        });
    }

    @Test
    void endToEndRolePanelsIncidentTypesInvestigationAuditAndPersistence() throws Exception {
        Admin admin = new Admin(0, "Chief Admin", "chief@cybershield.local", "555-0001",
                "chief", "placeholder", true, LocalDateTime.now(), null, 1, "SecOps");
        authService.registerInitialAdmin(admin, "ChiefPass!2026");

        SecurityAnalyst analyst = new SecurityAnalyst(0, "Alice SOC", "alice@cybershield.local", "555-0002",
                "alice", "placeholder", 2, "SOC");
        Reporter reporter = new Reporter(0, "Bob Rep", "bob@org.local", "555-0003",
                "bob", "placeholder", true, LocalDateTime.now(), null, "OrgOne");
        userService.createUser(admin, analyst, "AlicePass!2026");
        userService.createUser(admin, reporter, "BobPass!2026");

        // 1. Reporter logs in -> verifies RBAC navigation & submits all 3 incident types via ReportIncidentPanel
        authService.login("bob", "BobPass!2026");
        SwingUtilities.invokeAndWait(() -> {
            DashboardFrame dash = new DashboardFrame(authService.getCurrentUser(),
                    authService, userService, incidentService, investigationService, dashboardService, auditService);
            dash.setDialogsEnabled(false);

            assertFalse(dash.hasNavButton(DashboardFrame.PANEL_INVESTIGATIONS));
            assertFalse(dash.hasNavButton(DashboardFrame.PANEL_USERS));
            assertFalse(dash.hasNavButton(DashboardFrame.PANEL_AUDIT));
            assertFalse(dash.hasNavButton(DashboardFrame.PANEL_COMPLETION_HISTORY));
            assertEquals("Staff Only", dash.getTotalUserText());

            // Unauthorized direct navigation must stay on OVERVIEW
            dash.navigateToPanel(DashboardFrame.PANEL_USERS);
            assertEquals(DashboardFrame.PANEL_OVERVIEW, dash.getCurrentPanelKey());
            dash.navigateToPanel(DashboardFrame.PANEL_COMPLETION_HISTORY);
            assertEquals(DashboardFrame.PANEL_OVERVIEW, dash.getCurrentPanelKey());

            ReportIncidentPanel reportPanel = dash.getReportIncidentPanel();
            reportPanel.setDialogsEnabled(false);

            // Submit PhishingIncident
            reportPanel.selectIncidentType("PHISHING");
            reportPanel.setCommonFields("Urgent Phish", "Credential harvesting email", "198.51.100.10", "Mail Server");
            reportPanel.setPhishingFields("bad@evil.test", "http://evil.test/login", "Reset Now");
            reportPanel.submitIncident();
            assertTrue(reportPanel.getResultBannerText().contains("PHISHING"));

            // Submit MalwareIncident
            reportPanel.selectIncidentType("MALWARE");
            reportPanel.setCommonFields("Critical Ransomware", "Production DB encrypted", "10.0.0.55", "Finance Database");
            reportPanel.setMalwareFields("LockBit", "Ransomware", "C:\\temp\\drop.exe");
            reportPanel.submitIncident();
            assertTrue(reportPanel.getResultBannerText().contains("CRITICAL"));

            // Submit UnauthorizedAccessIncident
            reportPanel.selectIncidentType("UNAUTHORIZED_ACCESS");
            reportPanel.setCommonFields("Brute Force Attempt", "Repeated failed portal logins", "203.0.113.8", "Workstation-14");
            reportPanel.setUnauthorizedAccessFields("VPN", "/vpn/login", "botnet");
            reportPanel.submitIncident();
            assertTrue(reportPanel.getResultBannerText().contains("UNAUTHORIZED_ACCESS"));

            assertEquals("3", dash.getTotalIncidentText());
            IncidentManagementPanel incPanel = dash.getIncidentManagementPanel();
            assertEquals(3, incPanel.getDisplayedRowCount());
            assertFalse(incPanel.isUpdateButtonVisible());

            // Test UI combined search by Title (full & partial) and Incident ID with severity/status filters
            assertEquals(IncidentManagementPanel.SEARCH_BY_TITLE, incPanel.getSelectedSearchBy());
            incPanel.setSearchText("ransom");
            incPanel.triggerSearchFieldEnter();
            assertEquals(1, incPanel.getDisplayedRowCount());
            incPanel.setSearchText("Critical Ransomware");
            incPanel.searchIncident();
            assertEquals(1, incPanel.getDisplayedRowCount());
            incPanel.selectSeverityFilter("CRITICAL");
            assertEquals(1, incPanel.getDisplayedRowCount());
            incPanel.selectStatusFilter("OPEN");
            assertEquals(1, incPanel.getDisplayedRowCount());
            incPanel.selectStatusFilter("CLOSED");
            assertEquals(0, incPanel.getDisplayedRowCount());

            // Exact numeric Incident ID search combined with filters
            incPanel.resetSearchAndFilters();
            assertEquals(3, incPanel.getDisplayedRowCount());
            assertEquals(IncidentManagementPanel.SEARCH_BY_TITLE, incPanel.getSelectedSearchBy());
            int malwareId = (int) incPanel.getIncidentTable().getValueAt(1, 0);
            incPanel.selectSearchBy(IncidentManagementPanel.SEARCH_BY_INCIDENT_ID);
            incPanel.setSearchText(String.valueOf(malwareId));
            incPanel.searchIncident();
            assertEquals(1, incPanel.getDisplayedRowCount());
            assertEquals(malwareId, incPanel.getIncidentTable().getValueAt(0, 0));

            // Non-existing Incident ID returns 0 rows cleanly
            incPanel.setSearchText("99999");
            incPanel.searchIncident();
            assertEquals(0, incPanel.getDisplayedRowCount());

            // Empty and invalid Incident ID / Title validation messages
            incPanel.setSearchText("abc");
            incPanel.searchIncident();
            assertTrue(incPanel.getLastValidationMessage().contains("positive whole number"));
            incPanel.setSearchText("-5");
            incPanel.searchIncident();
            assertTrue(incPanel.getLastValidationMessage().contains("positive whole number"));
            incPanel.setSearchText(" ");
            incPanel.searchIncident();
            assertTrue(incPanel.getLastValidationMessage().contains("Incident ID"));

            incPanel.selectSearchBy(IncidentManagementPanel.SEARCH_BY_TITLE);
            incPanel.setSearchText("");
            incPanel.searchIncident();
            assertTrue(incPanel.getLastValidationMessage().contains("title keyword"));

            // Reset clears search, restores Title mode, and displays all incidents
            incPanel.selectSearchBy(IncidentManagementPanel.SEARCH_BY_INCIDENT_ID);
            incPanel.setSearchText("1");
            incPanel.resetSearchAndFilters();
            assertEquals(IncidentManagementPanel.SEARCH_BY_TITLE, incPanel.getSelectedSearchBy());
            assertEquals(3, incPanel.getDisplayedRowCount());

            incPanel.selectSeverityFilter("ALL");
            incPanel.selectStatusFilter("OPEN");
            assertEquals(3, incPanel.getDisplayedRowCount());

            dash.dispose();
        });
        authService.logout(reporter);

        // 2. Analyst logs in -> investigates Malware incident and completes it
        List<Incident> allIncidents = incidentService.getAllIncidents(admin);
        Incident malwareInc = allIncidents.stream()
                .filter(i -> "MALWARE".equals(i.getIncidentType()))
                .findFirst()
                .orElseThrow();

        authService.login("alice", "AlicePass!2026");
        SwingUtilities.invokeAndWait(() -> {
            DashboardFrame dash = new DashboardFrame(authService.getCurrentUser(),
                    authService, userService, incidentService, investigationService, dashboardService, auditService);
            dash.setDialogsEnabled(false);

            assertTrue(dash.hasNavButton(DashboardFrame.PANEL_INVESTIGATIONS));
            assertFalse(dash.hasNavButton(DashboardFrame.PANEL_USERS));
            assertFalse(dash.hasNavButton(DashboardFrame.PANEL_AUDIT));
            assertFalse(dash.hasNavButton(DashboardFrame.PANEL_COMPLETION_HISTORY));
            dash.navigateToPanel(DashboardFrame.PANEL_COMPLETION_HISTORY);
            assertEquals(DashboardFrame.PANEL_OVERVIEW, dash.getCurrentPanelKey());

            InvestigationPanel invPanel = dash.getInvestigationPanel();
            invPanel.setIncidentIdText(String.valueOf(malwareInc.getIncidentId()));
            invPanel.startInvestigation();
            assertNotNull(invPanel.getCurrentInvestigation());
            assertEquals("Status", invPanel.getInvestigationTable().getColumnName(3));
            assertEquals("Completed At", invPanel.getInvestigationTable().getColumnName(5));
            assertEquals("IN PROGRESS", invPanel.getInvestigationTable().getValueAt(0, 3));
            assertEquals("-", invPanel.getInvestigationTable().getValueAt(0, 5));

            invPanel.setFindingsText("Confirmed ransomware binary dropper");
            invPanel.addFinding();
            invPanel.setNoteAndAdd("Host quarantined");
            invPanel.completeInvestigation();
            assertNotNull(invPanel.getCurrentInvestigation().getCompletedAt());
            assertEquals("COMPLETED", invPanel.getInvestigationTable().getValueAt(0, 3));
            assertEquals(
                    invPanel.getCurrentInvestigation().getCompletedAt().format(DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm")),
                    invPanel.getInvestigationTable().getValueAt(0, 5));
            dash.dispose();
        });
        authService.logout(analyst);

        // 3. Close & reopen DB, Admin logs in -> verifies UserManagementPanel, AuditLogPanel & persistence
        dbConnection.closeConnection();
        initContext();
        authService.login("chief", "ChiefPass!2026");
        SwingUtilities.invokeAndWait(() -> {
            DashboardFrame dash = new DashboardFrame(authService.getCurrentUser(),
                    authService, userService, incidentService, investigationService, dashboardService, auditService);
            dash.setDialogsEnabled(false);

            assertEquals("3", dash.getTotalIncidentText());
            assertEquals("3", dash.getTotalUserText());

            UserManagementPanel userPanel = dash.getUserManagementPanel();
            assertEquals(3, userPanel.getDisplayedRowCount());
            assertTrue(userPanel.isUserDetailsButtonVisible());

            // No user selected -> friendly warning
            userPanel.getUserTable().clearSelection();
            assertNull(userPanel.openUserDetailsDialogForTest());
            assertTrue(userPanel.getLastValidationMessage().contains("select a user"));

            // Admin opens read-only User Details for Reporter and Security Analyst
            userPanel.setSearchText("bob");
            userPanel.searchUser();
            assertEquals(1, userPanel.getDisplayedRowCount());
            userPanel.getUserTable().setRowSelectionInterval(0, 0);
            var reporterDlg = userPanel.openUserDetailsDialogForTest();
            assertNotNull(reporterDlg);
            String reporterText = collectDialogLabelsAndVerifyReadOnly(reporterDlg);
            assertTrue(reporterText.contains("Basic Information"));
            assertTrue(reporterText.contains("Account Information"));
            assertTrue(reporterText.contains("Organization Information"));
            assertTrue(reporterText.contains("Bob Rep"));
            assertTrue(reporterText.contains("bob@org.local"));
            assertTrue(reporterText.contains("REPORTER"));
            assertTrue(reporterText.contains("OrgOne"));
            assertTrue(reporterText.contains("Active"));
            assertTrue(reporterText.contains("Close"));
            assertFalse(reporterText.contains("placeholder"));
            reporterDlg.dispose();

            userPanel.setSearchText("alice");
            userPanel.searchUser();
            assertEquals(1, userPanel.getDisplayedRowCount());
            userPanel.getUserTable().setRowSelectionInterval(0, 0);
            var analystDlg = userPanel.openUserDetailsDialogForTest();
            assertNotNull(analystDlg);
            String analystText = collectDialogLabelsAndVerifyReadOnly(analystDlg);
            assertTrue(analystText.contains("Alice SOC"));
            assertTrue(analystText.contains("SECURITY_ANALYST"));
            assertTrue(analystText.contains("SOC"));
            analystDlg.dispose();

            // Non-admin panels hide User Details button and reject Service-layer details lookup
            UserManagementPanel analystUserPanel = new UserManagementPanel(userService, analyst, null);
            assertFalse(analystUserPanel.isUserDetailsButtonVisible());
            assertThrows(SecurityException.class,
                    () -> userService.getUserDetails(analyst, analyst.getPersonId()));
            assertThrows(SecurityException.class,
                    () -> userService.getUserDetails(reporter, reporter.getPersonId()));

            AuditLogPanel auditPanel = dash.getAuditLogPanel();
            assertTrue(auditPanel.getDisplayedRowCount() >= 5);
            auditPanel.selectActionFilter("COMPLETE_INVESTIGATION");
            assertEquals(1, auditPanel.getDisplayedRowCount());
            auditPanel.setSearchText("Ransomware");
            auditPanel.searchLogs();
            assertEquals(0, auditPanel.getDisplayedRowCount());

            assertTrue(dash.hasNavButton(DashboardFrame.PANEL_COMPLETION_HISTORY));
            dash.navigateToPanel(DashboardFrame.PANEL_COMPLETION_HISTORY);
            assertEquals(DashboardFrame.PANEL_COMPLETION_HISTORY, dash.getCurrentPanelKey());
            var historyTable = dash.getCompletionHistoryTable();
            assertNotNull(historyTable);
            assertEquals(1, historyTable.getRowCount());
            assertEquals(malwareInc.getIncidentId(), historyTable.getValueAt(0, 1));
            assertEquals(analyst.getPersonId(), historyTable.getValueAt(0, 2));
            assertEquals(analyst.getPersonId() + " - Alice SOC", historyTable.getValueAt(0, 3));
            assertTrue(String.valueOf(historyTable.getValueAt(0, 6)).contains("COMPLETED"));

            dash.dispose();
        });

        assertEquals(IncidentStatus.RESOLVED,
                incidentService.getIncidentById(admin, malwareInc.getIncidentId()).getStatus());
    }

    private static String collectDialogLabelsAndVerifyReadOnly(java.awt.Container root) {
        StringBuilder sb = new StringBuilder();
        for (java.awt.Component c : root.getComponents()) {
            assertFalse(c instanceof javax.swing.text.JTextComponent,
                    "User details dialog should not contain editable text fields");
            if (c instanceof javax.swing.JLabel lbl) {
                sb.append(lbl.getText()).append('\n');
            } else if (c instanceof javax.swing.JButton btn) {
                sb.append(btn.getText()).append('\n');
            }
            if (c instanceof java.awt.Container child) {
                sb.append(collectDialogLabelsAndVerifyReadOnly(child));
            }
        }
        return sb.toString();
    }
}
