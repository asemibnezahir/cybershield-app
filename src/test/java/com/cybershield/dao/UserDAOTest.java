package com.cybershield.dao;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.cybershield.enums.UserRole;
import com.cybershield.model.Admin;
import com.cybershield.model.Reporter;
import com.cybershield.model.SecurityAnalyst;
import com.cybershield.model.User;
import com.cybershield.security.PasswordHasher;
import java.nio.file.Path;
import java.time.LocalDateTime;
import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class UserDAOTest {

    private DatabaseConnection dbConnection;
    private UserDAO userDAO;
    private PasswordHasher hasher;

    @BeforeEach
    void setUp(@TempDir Path tempDir) {
        System.setProperty("cybershield.db.url", "jdbc:sqlite:" + tempDir.resolve("users_test.db").toAbsolutePath());
        dbConnection = new DatabaseConnection();
        userDAO = new UserDAO(dbConnection.getConnection());
        hasher = new PasswordHasher();
    }

    @AfterEach
    void tearDown() {
        if (dbConnection != null) {
            dbConnection.closeConnection();
        }
        System.clearProperty("cybershield.db.url");
    }

    @Test
    void saveFindUpdateDeleteAndPolymorphicMapping() {
        Admin admin = new Admin(0, "Root Admin", "root@cybershield.local", "555-0001",
                "rootadmin", hasher.hashPassword("AdminPass!1"), true, LocalDateTime.now(), null, 1001, "SecOps");
        SecurityAnalyst analyst = new SecurityAnalyst(0, "Alice Analyst", "alice@cybershield.local", "555-0002",
                "alice", hasher.hashPassword("AnalystPass!1"), 1002, "SOC");
        Reporter reporter = new Reporter(0, "Bob Reporter", "bob@acme.example", "555-0003",
                "bob", hasher.hashPassword("ReporterPass!1"), true, LocalDateTime.now(), null, "Acme Corp");

        assertTrue(userDAO.saveUser(admin));
        assertTrue(userDAO.saveUser(analyst));
        assertTrue(userDAO.saveUser(reporter));

        assertTrue(admin.getPersonId() > 0);
        assertTrue(analyst.getPersonId() > 0);
        assertTrue(reporter.getPersonId() > 0);

        User foundAdmin = userDAO.findUserById(admin.getPersonId());
        assertInstanceOf(Admin.class, foundAdmin);
        assertEquals("SecOps", ((Admin) foundAdmin).getDepartment());

        User foundAnalyst = userDAO.findUserByUsername("alice");
        assertInstanceOf(SecurityAnalyst.class, foundAnalyst);
        assertEquals(UserRole.SECURITY_ANALYST, foundAnalyst.getRole());

        User foundReporter = userDAO.findUserById(reporter.getPersonId());
        assertInstanceOf(Reporter.class, foundReporter);
        assertEquals("Acme Corp", ((Reporter) foundReporter).getOrganizationName());

        List<User> all = userDAO.findAllUsers();
        assertEquals(3, all.size());

        // Update analyst department, name, active flag, and login timestamp
        analyst.updateName("Alice Updated");
        analyst.updateDept("Threat Intel");
        analyst.deactivateAccount();
        analyst.recordLogin(LocalDateTime.of(2026, 11, 26, 10, 30));
        assertTrue(userDAO.updateUser(analyst));

        User updatedAnalyst = userDAO.findUserById(analyst.getPersonId());
        assertEquals("Alice Updated", updatedAnalyst.getFullName());
        assertEquals("Threat Intel", ((SecurityAnalyst) updatedAnalyst).getDepartment());
        assertFalse(updatedAnalyst.isActive());
        assertEquals(LocalDateTime.of(2026, 11, 26, 10, 30), updatedAnalyst.getLastLoginAt());

        assertTrue(userDAO.deleteUser(reporter.getPersonId()));
        assertNull(userDAO.findUserById(reporter.getPersonId()));
        assertFalse(userDAO.deleteUser(99999));
    }

    @Test
    void persistsAcrossDatabaseRestartAndRejectsInvalidInputs() {
        Reporter reporter = new Reporter(0, "Jane Doe", "jane@org.local", "555-0099",
                "janedoe", hasher.hashPassword("JanePass!2026"), true, LocalDateTime.now(), null, "OrgX");
        assertTrue(userDAO.saveUser(reporter));
        int savedId = reporter.getPersonId();

        // Duplicate username must fail
        Reporter duplicate = new Reporter(0, "Other Doe", "other@org.local", "555-0100",
                "janedoe", hasher.hashPassword("OtherPass!2026"), true, LocalDateTime.now(), null, "OrgY");
        assertThrows(IllegalStateException.class, () -> userDAO.saveUser(duplicate));

        // Close and reopen connection
        dbConnection.closeConnection();
        userDAO = new UserDAO(dbConnection.getConnection());
        User reloaded = userDAO.findUserById(savedId);
        assertNotNull(reloaded);
        assertEquals("janedoe", reloaded.getUsername());

        assertThrows(IllegalArgumentException.class, () -> userDAO.saveUser(null));
        assertThrows(IllegalArgumentException.class, () -> userDAO.findUserById(0));
        assertThrows(IllegalArgumentException.class, () -> userDAO.findUserByUsername("  "));
        assertThrows(IllegalArgumentException.class, () -> userDAO.deleteUser(-1));
    }
}
