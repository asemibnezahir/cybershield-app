package com.cybershield.ui;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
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
            assertEquals("Staff Only", dash.getTotalUserText());

            // Unauthorized direct navigation must stay on OVERVIEW
            dash.navigateToPanel(DashboardFrame.PANEL_USERS);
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

            // Test UI combined search and filter
            incPanel.setSearchText("Ransomware");
            incPanel.searchIncident();
            assertEquals(1, incPanel.getDisplayedRowCount());
            incPanel.selectSeverityFilter("CRITICAL");
            assertEquals(1, incPanel.getDisplayedRowCount());
            incPanel.selectStatusFilter("OPEN");
            assertEquals(1, incPanel.getDisplayedRowCount());
            incPanel.setSearchText("");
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

            InvestigationPanel invPanel = dash.getInvestigationPanel();
            invPanel.setIncidentIdText(String.valueOf(malwareInc.getIncidentId()));
            invPanel.startInvestigation();
            assertNotNull(invPanel.getCurrentInvestigation());

            invPanel.setFindingsText("Confirmed ransomware binary dropper");
            invPanel.addFinding();
            invPanel.setNoteAndAdd("Host quarantined");
            invPanel.completeInvestigation();
            assertNotNull(invPanel.getCurrentInvestigation().getCompletedAt());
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
            userPanel.setSearchText("alice");
            userPanel.searchUser();
            assertEquals(1, userPanel.getDisplayedRowCount());

            AuditLogPanel auditPanel = dash.getAuditLogPanel();
            assertTrue(auditPanel.getDisplayedRowCount() >= 5);
            auditPanel.selectActionFilter("COMPLETE_INVESTIGATION");
            assertEquals(1, auditPanel.getDisplayedRowCount());
            auditPanel.setSearchText("Ransomware");
            auditPanel.searchLogs();
            assertEquals(0, auditPanel.getDisplayedRowCount());

            dash.dispose();
        });

        assertEquals(IncidentStatus.RESOLVED,
                incidentService.getIncidentById(admin, malwareInc.getIncidentId()).getStatus());
    }
}
