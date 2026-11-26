package com.cybershield.dao;

import com.cybershield.security.PasswordHasher;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.LocalDateTime;

/**
 * Manages SQLite database connections, foreign key enforcement, and schema initialization.
 */
public class DatabaseConnection {

    private static final String DB_URL = "jdbc:sqlite:cybershield.db";
    private static final String DB_URL_PROPERTY = "cybershield.db.url";

    private static final String INIT_ADMIN_USERNAME_PROP = "cybershield.init.admin.username";
    private static final String INIT_ADMIN_PASSWORD_PROP = "cybershield.init.admin.password";
    private static final String INIT_ADMIN_FULLNAME_PROP = "cybershield.init.admin.fullname";
    private static final String INIT_ADMIN_EMAIL_PROP = "cybershield.init.admin.email";
    private static final String INIT_ADMIN_CONTACT_PROP = "cybershield.init.admin.contact";
    private static final String INIT_ADMIN_DEPT_PROP = "cybershield.init.admin.department";

    private Connection connection;

    public DatabaseConnection() {
        this.connection = createConnection();
        initializeDatabase();
    }

    /**
     * Returns an active SQLite connection with foreign keys enabled, reconnecting if closed.
     */
    public synchronized Connection getConnection() {
        try {
            if (connection == null || connection.isClosed()) {
                connection = createConnection();
                initializeDatabase();
            }
            return connection;
        } catch (SQLException e) {
            throw new IllegalStateException("Failed to verify or open SQLite connection.", e);
        }
    }

    /**
     * Safely closes the managed SQLite connection if open.
     */
    public synchronized void closeConnection() {
        if (connection != null) {
            try {
                if (!connection.isClosed()) {
                    connection.close();
                }
            } catch (SQLException e) {
                throw new IllegalStateException("Failed to close SQLite connection.", e);
            } finally {
                connection = null;
            }
        }
    }

    private Connection createConnection() {
        String configuredUrl = System.getProperty(DB_URL_PROPERTY);
        String targetUrl = (configuredUrl != null && !configuredUrl.isBlank()) ? configuredUrl.trim() : DB_URL;
        try {
            Connection conn = DriverManager.getConnection(targetUrl);
            try (Statement stmt = conn.createStatement()) {
                stmt.execute("PRAGMA foreign_keys = ON");
            }
            return conn;
        } catch (SQLException e) {
            throw new IllegalStateException("Failed to connect to SQLite database.", e);
        }
    }

    private void initializeDatabase() {
        Connection conn = this.connection;
        if (conn == null) {
            throw new IllegalStateException("Cannot initialize database with null connection.");
        }

        boolean originalAutoCommit;
        try {
            originalAutoCommit = conn.getAutoCommit();
            conn.setAutoCommit(false);
        } catch (SQLException e) {
            throw new IllegalStateException("Failed to begin database initialization transaction.", e);
        }

        try (Statement stmt = conn.createStatement()) {
            stmt.execute("PRAGMA foreign_keys = ON");

            stmt.execute("""
                    CREATE TABLE IF NOT EXISTS users (
                        user_id INTEGER PRIMARY KEY AUTOINCREMENT,
                        full_name TEXT NOT NULL,
                        email TEXT NOT NULL UNIQUE,
                        contact_number TEXT NOT NULL,
                        username TEXT NOT NULL UNIQUE,
                        password_hash TEXT NOT NULL,
                        role TEXT NOT NULL CHECK (role IN ('ADMIN', 'SECURITY_ANALYST', 'REPORTER')),
                        is_active INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0, 1)),
                        created_at TEXT NOT NULL,
                        last_login_at TEXT,
                        staff_id INTEGER UNIQUE,
                        department TEXT,
                        organization_name TEXT
                    )
                    """);

            stmt.execute("""
                    CREATE TABLE IF NOT EXISTS incidents (
                        incident_id INTEGER PRIMARY KEY AUTOINCREMENT,
                        incident_type TEXT NOT NULL CHECK (incident_type IN ('PHISHING', 'MALWARE', 'UNAUTHORIZED_ACCESS')),
                        title TEXT NOT NULL,
                        description TEXT NOT NULL,
                        status TEXT NOT NULL CHECK (status IN ('OPEN', 'IN_PROGRESS', 'RESOLVED', 'CLOSED')),
                        severity TEXT NOT NULL CHECK (severity IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
                        reported_at TEXT NOT NULL,
                        source_address TEXT,
                        affected_asset TEXT,
                        risk_score INTEGER NOT NULL DEFAULT 0 CHECK (risk_score >= 0 AND risk_score <= 100),
                        reported_by INTEGER,
                        sender_email TEXT,
                        suspicious_url TEXT,
                        email_subject TEXT,
                        malware_name TEXT,
                        malware_type TEXT,
                        infected_file_path TEXT,
                        access_type TEXT,
                        target_resource TEXT,
                        attempted_by TEXT,
                        FOREIGN KEY (reported_by) REFERENCES users(user_id) ON DELETE SET NULL
                    )
                    """);

            stmt.execute("""
                    CREATE TABLE IF NOT EXISTS investigations (
                        investigation_id INTEGER PRIMARY KEY AUTOINCREMENT,
                        incident_id INTEGER NOT NULL,
                        analyst_id INTEGER NOT NULL,
                        findings TEXT NOT NULL DEFAULT '',
                        notes TEXT NOT NULL DEFAULT '',
                        started_at TEXT NOT NULL,
                        completed_at TEXT,
                        FOREIGN KEY (incident_id) REFERENCES incidents(incident_id) ON DELETE CASCADE,
                        FOREIGN KEY (analyst_id) REFERENCES users(user_id) ON DELETE RESTRICT
                    )
                    """);

            stmt.execute("""
                    CREATE TABLE IF NOT EXISTS audit_logs (
                        log_id INTEGER PRIMARY KEY AUTOINCREMENT,
                        user_id INTEGER,
                        action TEXT NOT NULL,
                        details TEXT,
                        timestamp TEXT NOT NULL,
                        FOREIGN KEY (user_id) REFERENCES users(user_id) ON DELETE SET NULL
                    )
                    """);

            stmt.execute("CREATE INDEX IF NOT EXISTS idx_users_role ON users(role)");
            stmt.execute("CREATE INDEX IF NOT EXISTS idx_incidents_status ON incidents(status)");
            stmt.execute("CREATE INDEX IF NOT EXISTS idx_incidents_severity ON incidents(severity)");
            stmt.execute("CREATE INDEX IF NOT EXISTS idx_incidents_reported_by ON incidents(reported_by)");
            stmt.execute("CREATE INDEX IF NOT EXISTS idx_investigations_incident_id ON investigations(incident_id)");
            stmt.execute("CREATE INDEX IF NOT EXISTS idx_investigations_analyst_id ON investigations(analyst_id)");
            stmt.execute("CREATE INDEX IF NOT EXISTS idx_audit_logs_user_id ON audit_logs(user_id)");
            stmt.execute("CREATE INDEX IF NOT EXISTS idx_audit_logs_action ON audit_logs(action)");

            bootstrapInitialAdminIfConfigured(conn);

            conn.commit();
        } catch (SQLException e) {
            try {
                conn.rollback();
            } catch (SQLException rollbackEx) {
                e.addSuppressed(rollbackEx);
            }
            throw new IllegalStateException("Failed to initialize CyberShield database schema.", e);
        } finally {
            try {
                conn.setAutoCommit(originalAutoCommit);
            } catch (SQLException ignored) {
                // Keep original exception if thrown above.
            }
        }
    }

    /**
     * Provisions an initial administrator account only when no ADMIN exists and explicit
     * operator-supplied setup credentials are provided via system properties or environment variables.
     * Never uses hardcoded plaintext passwords or default public credentials.
     */
    private void bootstrapInitialAdminIfConfigured(Connection conn) throws SQLException {
        if (hasExistingAdmin(conn)) {
            return;
        }

        String adminPassword = resolveConfigValue(INIT_ADMIN_PASSWORD_PROP, "CYBERSHIELD_INIT_ADMIN_PASSWORD");
        if (adminPassword == null || adminPassword.isEmpty()) {
            return;
        }
        if (adminPassword.length() < 8) {
            throw new IllegalArgumentException("Initial administrator password must be at least 8 characters.");
        }

        String username = resolveConfigValue(INIT_ADMIN_USERNAME_PROP, "CYBERSHIELD_INIT_ADMIN_USERNAME");
        if (username == null || username.isBlank()) {
            throw new IllegalArgumentException("Initial administrator username must be provided with setup password.");
        }

        String fullName = resolveOrDefault(INIT_ADMIN_FULLNAME_PROP, "CYBERSHIELD_INIT_ADMIN_FULLNAME", "System Administrator");
        String email = resolveOrDefault(INIT_ADMIN_EMAIL_PROP, "CYBERSHIELD_INIT_ADMIN_EMAIL", username.trim() + "@cybershield.local");
        String contact = resolveOrDefault(INIT_ADMIN_CONTACT_PROP, "CYBERSHIELD_INIT_ADMIN_CONTACT", "N/A");
        String department = resolveOrDefault(INIT_ADMIN_DEPT_PROP, "CYBERSHIELD_INIT_ADMIN_DEPARTMENT", "Security Operations");

        PasswordHasher hasher = new PasswordHasher();
        String passwordHash = hasher.hashPassword(adminPassword);

        String insertSql = """
                INSERT INTO users (
                    full_name, email, contact_number, username, password_hash,
                    role, is_active, created_at, staff_id, department
                ) VALUES (?, ?, ?, ?, ?, 'ADMIN', 1, ?, 1, ?)
                """;
        try (PreparedStatement pstmt = conn.prepareStatement(insertSql)) {
            pstmt.setString(1, fullName.trim());
            pstmt.setString(2, email.trim());
            pstmt.setString(3, contact.trim());
            pstmt.setString(4, username.trim());
            pstmt.setString(5, passwordHash);
            pstmt.setString(6, LocalDateTime.now().toString());
            pstmt.setString(7, department.trim());
            pstmt.executeUpdate();
        }
    }

    private boolean hasExistingAdmin(Connection conn) throws SQLException {
        String countSql = "SELECT COUNT(*) FROM users WHERE role = 'ADMIN'";
        try (PreparedStatement pstmt = conn.prepareStatement(countSql);
             ResultSet rs = pstmt.executeQuery()) {
            return rs.next() && rs.getInt(1) > 0;
        }
    }

    private String resolveConfigValue(String propertyKey, String envKey) {
        String propValue = System.getProperty(propertyKey);
        if (propValue != null && !propValue.isEmpty()) {
            return propValue;
        }
        String envValue = System.getenv(envKey);
        return (envValue != null && !envValue.isEmpty()) ? envValue : null;
    }

    private String resolveOrDefault(String propertyKey, String envKey, String fallback) {
        String value = resolveConfigValue(propertyKey, envKey);
        return (value != null && !value.isBlank()) ? value : fallback;
    }
}
