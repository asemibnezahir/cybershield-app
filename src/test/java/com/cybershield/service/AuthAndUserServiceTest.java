package com.cybershield.service;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.cybershield.dao.AuditLogDAO;
import com.cybershield.dao.DatabaseConnection;
import com.cybershield.dao.UserDAO;
import com.cybershield.model.Admin;
import com.cybershield.model.Reporter;
import com.cybershield.model.SecurityAnalyst;
import com.cybershield.model.User;
import com.cybershield.security.PasswordHasher;
import java.nio.file.Path;
import java.sql.Connection;
import java.time.LocalDateTime;
import com.cybershield.enums.UserRole;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class AuthAndUserServiceTest {

    private DatabaseConnection dbConnection;
    private AuthService authService;
    private UserService userService;
    private AuditService auditService;
    private PasswordHasher hasher;

    @BeforeEach
    void setUp(@TempDir Path tempDir) {
        System.setProperty("cybershield.db.url", "jdbc:sqlite:" + tempDir.resolve("auth_users.db").toAbsolutePath());
        dbConnection = new DatabaseConnection();
        initServices();
    }

    private void initServices() {
        Connection conn = dbConnection.getConnection();
        UserDAO userDAO = new UserDAO(conn);
        AuditLogDAO auditLogDAO = new AuditLogDAO(conn);
        hasher = new PasswordHasher();
        auditService = new AuditService(auditLogDAO);
        authService = new AuthService(userDAO, hasher, auditService);
        userService = new UserService(userDAO, hasher, auditService, authService);
    }

    @AfterEach
    void tearDown() {
        if (dbConnection != null) {
            dbConnection.closeConnection();
        }
        System.clearProperty("cybershield.db.url");
    }

    @Test
    void firstRunAdminSetupLoginPasswordChangeAndPersistence() {
        assertFalse(authService.hasAnyAdmin());

        Admin initialAdmin = new Admin(0, "Chief Admin", "chief@cybershield.local", "555-0001",
                "chiefadmin", "placeholder", true, LocalDateTime.now(), null, 1, "SecOps");
        assertTrue(authService.registerInitialAdmin(initialAdmin, "AdminSecret!2026"));
        assertTrue(authService.hasAnyAdmin());

        // Second initial admin registration must be blocked
        Admin secondAttempt = new Admin(0, "Fake Admin", "fake@cybershield.local", "555-0002",
                "fakeadmin", "placeholder", true, LocalDateTime.now(), null, 2, "SecOps");
        assertThrows(SecurityException.class,
                () -> authService.registerInitialAdmin(secondAttempt, "FakePass!2026"));

        // Invalid password returns null; valid login sets currentUser and updates lastLoginAt
        assertNull(authService.login("chiefadmin", "WrongPass!2026"));
        User loggedIn = authService.login("chiefadmin", "AdminSecret!2026");
        assertNotNull(loggedIn);
        assertNotNull(loggedIn.getLastLoginAt());
        assertEquals(loggedIn.getPersonId(), authService.getCurrentUser().getPersonId());

        // UML cngPass works for authenticated session user, refreshes session user & persists across DB restart
        assertTrue(authService.cngPass(loggedIn.getPersonId(), "NewAdminSecret!2026"));
        assertTrue(hasher.verifyPassword("NewAdminSecret!2026", authService.getCurrentUser().getPasswordHash()));
        authService.logout(loggedIn);
        assertNull(authService.getCurrentUser());

        dbConnection.closeConnection();
        initServices();
        assertNull(authService.login("chiefadmin", "AdminSecret!2026"));
        assertNotNull(authService.login("chiefadmin", "NewAdminSecret!2026"));
    }

    @Test
    void enforcesRbacAndSafeAccountManagementInUserService() {
        Admin admin = new Admin(0, "Root Admin", "root@cybershield.local", "555-0001",
                "rootadmin", "placeholder", true, LocalDateTime.now(), null, 1, "SecOps");
        assertTrue(authService.registerInitialAdmin(admin, "RootSecret!2026"));

        // Unauthenticated single-arg UML calls must throw SecurityException
        Reporter reporter = new Reporter(0, "Bob Rep", "bob@acme.local", "555-0010",
                "bobrep", "placeholder", true, LocalDateTime.now(), null, "Acme");
        assertThrows(SecurityException.class, () -> userService.createUser(reporter));
        assertThrows(SecurityException.class, () -> userService.getAllUsers());

        // Admin creates SecurityAnalyst and Reporter with PBKDF2 hashing
        SecurityAnalyst analyst = new SecurityAnalyst(0, "Alice SOC", "alice@cybershield.local", "555-0020",
                "alicesoc", "placeholder", 2, "SOC");
        assertTrue(userService.createUser(admin, analyst, "AnalystPass!2026"));
        assertTrue(userService.createUser(admin, reporter, "ReporterPass!2026"));

        // Stored hash is PBKDF2, not plaintext
        User loadedReporter = userService.getUserById(admin, reporter.getPersonId());
        assertFalse("ReporterPass!2026".equals(loadedReporter.getPasswordHash()));
        assertTrue(hasher.verifyPassword("ReporterPass!2026", loadedReporter.getPasswordHash()));

        // Non-ADMIN roles cannot manage users
        assertThrows(SecurityException.class, () -> userService.getAllUsers(analyst));
        assertThrows(SecurityException.class, () -> userService.getAllUsers(reporter));
        assertThrows(SecurityException.class, () -> userService.deleteUser(analyst, reporter.getPersonId()));
        assertThrows(SecurityException.class, () -> userService.setUserActive(reporter, analyst.getPersonId(), false));
        assertThrows(SecurityException.class, () -> userService.getUserById(reporter, analyst.getPersonId()));

        // Self-service password change requires valid oldPassword
        assertFalse(authService.cngPass(reporter, reporter.getPersonId(), "WrongOld!", "NewPass!2026"));
        assertTrue(authService.cngPass(reporter, reporter.getPersonId(), "ReporterPass!2026", "NewPass!2026"));
        assertNotNull(authService.login("bobrep", "NewPass!2026"));

        // Deactivated user cannot log in
        assertTrue(userService.setUserActive(admin, reporter.getPersonId(), false));
        assertThrows(SecurityException.class, () -> authService.login("bobrep", "NewPass!2026"));

        // Admin cannot delete or deactivate self / last active admin
        assertThrows(IllegalStateException.class, () -> userService.deleteUser(admin, admin.getPersonId()));
        assertThrows(IllegalStateException.class, () -> userService.setUserActive(admin, admin.getPersonId(), false));

        // Search works for admin and audit logs record actions
        assertEquals(1, userService.searchUsers(admin, "alice").size());
        assertFalse(auditService.getAllAuditLogs(admin).isEmpty());
        assertThrows(SecurityException.class, () -> auditService.getAllAuditLogs(analyst));
        assertThrows(SecurityException.class, () -> auditService.getAllAuditLogs(reporter));

        // Duplicate username and email produce clear validation errors
        Reporter dupUsername = new Reporter(0, "Dup User", "unique_dup@acme.local", "555-0030",
                "alicesoc", "placeholder", true, LocalDateTime.now(), null, "Acme");
        IllegalArgumentException dupUserEx = assertThrows(IllegalArgumentException.class,
                () -> userService.createUser(admin, dupUsername, "ValidPass!2026"));
        assertTrue(dupUserEx.getMessage().contains("Username"));

        Reporter dupEmail = new Reporter(0, "Dup Email", "alice@cybershield.local", "555-0031",
                "uniqueuser2", "placeholder", true, LocalDateTime.now(), null, "Acme");
        IllegalArgumentException dupEmailEx = assertThrows(IllegalArgumentException.class,
                () -> userService.createUser(admin, dupEmail, "ValidPass!2026"));
        assertTrue(dupEmailEx.getMessage().contains("Email"));

        // Invalid email format rejected at domain level
        assertThrows(IllegalArgumentException.class, () -> new Reporter(
                0, "Bad Email", "invalid-email@nodot", "555-0032",
                "bademail", "hash", true, LocalDateTime.now(), null, "Acme"));

        // Admin-only getUserDetails returns complete non-sensitive view across all roles
        UserService.UserDetailsView adminDetails = userService.getUserDetails(admin, admin.getPersonId());
        assertEquals("rootadmin", adminDetails.username());
        assertEquals(UserRole.ADMIN, adminDetails.role());
        assertEquals("SecOps", adminDetails.organizationOrDepartment());

        UserService.UserDetailsView analystDetails = userService.getUserDetails(admin, analyst.getPersonId());
        assertEquals("Alice SOC", analystDetails.fullName());
        assertEquals("SOC", analystDetails.organizationOrDepartment());
        assertEquals(null, analystDetails.lastLoginAt());

        UserService.UserDetailsView reporterDetails = userService.getUserDetails(admin, reporter.getPersonId());
        assertEquals("Acme", reporterDetails.organizationOrDepartment());
        assertFalse(reporterDetails.active());

        // Non-admin and unauthenticated callers are strictly rejected in Service Layer
        assertThrows(SecurityException.class, () -> userService.getUserDetails(analyst, analyst.getPersonId()));
        assertThrows(SecurityException.class, () -> userService.getUserDetails(reporter, reporter.getPersonId()));
        assertThrows(SecurityException.class, () -> userService.getUserDetails(null, admin.getPersonId()));

        authService.logout(authService.getCurrentUser());
        assertNotNull(authService.login("alicesoc", "AnalystPass!2026"));
        assertThrows(SecurityException.class, () -> userService.getUserDetails(analyst.getPersonId()));
        authService.logout(analyst);

        assertNotNull(authService.login("rootadmin", "RootSecret!2026"));
        assertEquals("Alice SOC", userService.getUserDetails(analyst.getPersonId()).fullName());
        assertThrows(IllegalArgumentException.class, () -> userService.getUserDetails(admin, 99999));
    }
}
