package com.cybershield.dao;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.cybershield.security.PasswordHasher;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.HashSet;
import java.util.Set;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class DatabaseConnectionTest {

    private DatabaseConnection dbConnection;

    @AfterEach
    void tearDown() {
        if (dbConnection != null) {
            dbConnection.closeConnection();
        }
        System.clearProperty("cybershield.db.url");
        System.clearProperty("cybershield.init.admin.username");
        System.clearProperty("cybershield.init.admin.password");
        System.clearProperty("cybershield.init.admin.fullname");
        System.clearProperty("cybershield.init.admin.email");
        System.clearProperty("cybershield.init.admin.contact");
        System.clearProperty("cybershield.init.admin.department");
    }

    @Test
    void initializesRequiredTablesAndEnforcesForeignKeys(@TempDir Path tempDir) throws SQLException {
        Path dbFile = tempDir.resolve("test_init.db");
        System.setProperty("cybershield.db.url", "jdbc:sqlite:" + dbFile.toAbsolutePath());

        dbConnection = new DatabaseConnection();
        Connection conn = dbConnection.getConnection();
        assertNotNull(conn);
        assertFalse(conn.isClosed());

        // Verify PRAGMA foreign_keys is ON and PRAGMA busy_timeout is 5000
        try (Statement stmt = conn.createStatement();
             ResultSet rs = stmt.executeQuery("PRAGMA foreign_keys")) {
            assertTrue(rs.next());
            assertEquals(1, rs.getInt(1));
        }
        try (Statement stmt = conn.createStatement();
             ResultSet rs = stmt.executeQuery("PRAGMA busy_timeout")) {
            assertTrue(rs.next());
            assertEquals(5000, rs.getInt(1));
        }

        // Verify all 4 required tables exist
        Set<String> tables = new HashSet<>();
        try (PreparedStatement pstmt = conn.prepareStatement(
                "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'");
             ResultSet rs = pstmt.executeQuery()) {
            while (rs.next()) {
                tables.add(rs.getString("name"));
            }
        }
        assertTrue(tables.contains("users"));
        assertTrue(tables.contains("incidents"));
        assertTrue(tables.contains("investigations"));
        assertTrue(tables.contains("audit_logs"));

        // Verify NO hardcoded default admin exists when setup properties are absent
        try (Statement stmt = conn.createStatement();
             ResultSet rs = stmt.executeQuery("SELECT COUNT(*) FROM users")) {
            assertTrue(rs.next());
            assertEquals(0, rs.getInt(1));
        }
    }

    @Test
    void rejectsInvalidForeignKeysAndCheckConstraints(@TempDir Path tempDir) throws SQLException {
        Path dbFile = tempDir.resolve("test_fk.db");
        System.setProperty("cybershield.db.url", "jdbc:sqlite:" + dbFile.toAbsolutePath());

        dbConnection = new DatabaseConnection();
        Connection conn = dbConnection.getConnection();

        // Inserting investigation referencing non-existent incident_id and analyst_id must fail
        try (PreparedStatement pstmt = conn.prepareStatement(
                "INSERT INTO investigations (incident_id, analyst_id, findings, notes, started_at) "
                        + "VALUES (?, ?, ?, ?, ?)")) {
            pstmt.setInt(1, 9999);
            pstmt.setInt(2, 9999);
            pstmt.setString(3, "Test");
            pstmt.setString(4, "Test");
            pstmt.setString(5, "2026-11-26T12:00:00");
            assertThrows(SQLException.class, pstmt::executeUpdate);
        }

        // Inserting incident with invalid risk_score (>100) must fail CHECK constraint
        try (PreparedStatement pstmt = conn.prepareStatement(
                "INSERT INTO incidents (incident_type, title, description, status, severity, reported_at, risk_score) "
                        + "VALUES ('PHISHING', 'Test', 'Desc', 'OPEN', 'HIGH', '2026-11-26T12:00:00', 150)")) {
            assertThrows(SQLException.class, pstmt::executeUpdate);
        }
    }

    @Test
    void firstRunAdminSetupHashesPasswordAndPersistsAcrossRestart(@TempDir Path tempDir) throws SQLException {
        Path dbFile = tempDir.resolve("test_persist.db");
        String dbUrl = "jdbc:sqlite:" + dbFile.toAbsolutePath();
        String setupPassword = "OperatorSetup!2026";

        System.setProperty("cybershield.db.url", dbUrl);
        System.setProperty("cybershield.init.admin.username", "sysadmin");
        System.setProperty("cybershield.init.admin.password", setupPassword);

        dbConnection = new DatabaseConnection();
        Connection conn1 = dbConnection.getConnection();

        String storedHash;
        try (PreparedStatement pstmt = conn1.prepareStatement(
                "SELECT username, password_hash, role FROM users WHERE username = ?")) {
            pstmt.setString(1, "sysadmin");
            try (ResultSet rs = pstmt.executeQuery()) {
                assertTrue(rs.next());
                assertEquals("ADMIN", rs.getString("role"));
                storedHash = rs.getString("password_hash");
                assertFalse(storedHash.contains(setupPassword));
            }
        }

        PasswordHasher hasher = new PasswordHasher();
        assertTrue(hasher.verifyPassword(setupPassword, storedHash));

        // Simulate application shutdown and restart
        dbConnection.closeConnection();
        assertTrue(conn1.isClosed());

        System.clearProperty("cybershield.init.admin.password");
        dbConnection = new DatabaseConnection();
        Connection conn2 = dbConnection.getConnection();

        try (Statement stmt = conn2.createStatement();
             ResultSet rs = stmt.executeQuery("SELECT COUNT(*) FROM users WHERE role = 'ADMIN'")) {
            assertTrue(rs.next());
            assertEquals(1, rs.getInt(1));
        }

        // Verify getConnection() recovers cleanly after closeConnection()
        dbConnection.closeConnection();
        Connection reopened = dbConnection.getConnection();
        assertNotNull(reopened);
        assertFalse(reopened.isClosed());
    }

    @Test
    void rejectsShortInitialAdminBootstrapPasswordAndRollsBack(@TempDir Path tempDir) {
        Path dbFile = tempDir.resolve("test_bad_bootstrap.db");
        System.setProperty("cybershield.db.url", "jdbc:sqlite:" + dbFile.toAbsolutePath());
        System.setProperty("cybershield.init.admin.username", "sysadmin");
        System.setProperty("cybershield.init.admin.password", "short");

        IllegalArgumentException ex = assertThrows(IllegalArgumentException.class, DatabaseConnection::new);
        assertTrue(ex.getMessage().contains("at least 8 characters"));
    }
}
