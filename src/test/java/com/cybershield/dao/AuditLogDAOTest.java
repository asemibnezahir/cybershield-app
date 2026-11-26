package com.cybershield.dao;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.cybershield.model.AuditLog;
import com.cybershield.model.Reporter;
import com.cybershield.security.PasswordHasher;
import java.nio.file.Path;
import java.time.LocalDateTime;
import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class AuditLogDAOTest {

    private DatabaseConnection dbConnection;
    private UserDAO userDAO;
    private AuditLogDAO auditLogDAO;
    private int userId;

    @BeforeEach
    void setUp(@TempDir Path tempDir) {
        System.setProperty("cybershield.db.url", "jdbc:sqlite:" + tempDir.resolve("audit_test.db").toAbsolutePath());
        dbConnection = new DatabaseConnection();
        userDAO = new UserDAO(dbConnection.getConnection());
        auditLogDAO = new AuditLogDAO(dbConnection.getConnection());

        PasswordHasher hasher = new PasswordHasher();
        Reporter user = new Reporter(0, "Audit User", "audit@cybershield.local", "555-3333",
                "audituser", hasher.hashPassword("AuditPass!123"), true, LocalDateTime.now(), null, "SecLab");
        userDAO.saveUser(user);
        userId = user.getPersonId();
    }

    @AfterEach
    void tearDown() {
        if (dbConnection != null) {
            dbConnection.closeConnection();
        }
        System.clearProperty("cybershield.db.url");
    }

    @Test
    void saveAndQueryLogsByAllUserAndAction() {
        AuditLog loginLog = new AuditLog(0, userId, "LOGIN", "User logged in successfully", LocalDateTime.now().minusMinutes(5));
        AuditLog reportLog = new AuditLog(0, userId, "REPORT_INCIDENT", "Reported Phishing incident", LocalDateTime.now());
        AuditLog systemLog = new AuditLog(0, 0, "SYSTEM_INIT", "System schema verified", LocalDateTime.now().minusMinutes(10));

        assertTrue(auditLogDAO.saveLog(loginLog));
        assertTrue(auditLogDAO.saveLog(reportLog));
        assertTrue(auditLogDAO.saveLog(systemLog));

        assertTrue(loginLog.getLogId() > 0);
        assertTrue(reportLog.getLogId() > 0);
        assertTrue(systemLog.getLogId() > 0);

        List<AuditLog> all = auditLogDAO.findAllLogs();
        assertEquals(3, all.size());
        assertEquals("REPORT_INCIDENT", all.get(0).getAction());

        List<AuditLog> byUser = auditLogDAO.findLogsByUser(userId);
        assertEquals(2, byUser.size());

        List<AuditLog> byAction = auditLogDAO.findLogsByAction("LOGIN");
        assertEquals(1, byAction.size());
        assertEquals("User logged in successfully", byAction.get(0).getDetails());

        // Persists across connection restart
        dbConnection.closeConnection();
        auditLogDAO = new AuditLogDAO(dbConnection.getConnection());
        assertEquals(3, auditLogDAO.findAllLogs().size());
    }

    @Test
    void enforcesForeignKeysAndRejectsInvalidInputs() {
        AuditLog invalidUserLog = new AuditLog(0, 99999, "LOGIN", "Non-existent user", LocalDateTime.now());
        assertThrows(IllegalStateException.class, () -> auditLogDAO.saveLog(invalidUserLog));

        assertThrows(IllegalArgumentException.class, () -> auditLogDAO.saveLog(null));
        assertThrows(IllegalArgumentException.class, () -> auditLogDAO.saveLog(new AuditLog()));
        assertThrows(IllegalArgumentException.class, () -> auditLogDAO.findLogsByUser(0));
        assertThrows(IllegalArgumentException.class, () -> auditLogDAO.findLogsByAction("  "));
    }
}
