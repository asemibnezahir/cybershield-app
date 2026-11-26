package com.cybershield.dao;

import com.cybershield.security.PasswordHasher;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.sql.Types;
import java.time.LocalDateTime;
import java.util.function.Supplier;

/**
 * Manages SQLite database connections, foreign key enforcement, busy timeout,
 * schema initialization, and shared JDBC/transaction helpers.
 */
public class DatabaseConnection {

    private static final String APP_DATA_DIR_NAME = "CyberShield";
    private static final String DB_FILE_NAME = "cybershield.db";
    private static final String SQLITE_PREFIX = "jdbc:sqlite:";
    private static final String DB_URL_PROPERTY = "cybershield.db.url";
    private static final String LOCALAPPDATA_ENV = "LOCALAPPDATA";
    private static final int BUSY_TIMEOUT_MS = 5000;

    private static final String INIT_ADMIN_USERNAME_PROP = "cybershield.init.admin.username";
    private static final String INIT_ADMIN_PASSWORD_PROP = "cybershield.init.admin.password";
    private static final String INIT_ADMIN_FULLNAME_PROP = "cybershield.init.admin.fullname";
    private static final String INIT_ADMIN_EMAIL_PROP = "cybershield.init.admin.email";
    private static final String INIT_ADMIN_CONTACT_PROP = "cybershield.init.admin.contact";
    private static final String INIT_ADMIN_DEPT_PROP = "cybershield.init.admin.department";

    private Connection connection;

    public DatabaseConnection() {
        this.connection = createConnection();
        try {
            initializeDatabase();
        } catch (RuntimeException ex) {
            closeConnection();
            throw ex;
        }
    }

    /**
     * Returns an active SQLite connection with foreign keys and busy timeout enabled.
     */
    public synchronized Connection getConnection() {
        try {
            if (connection == null || connection.isClosed()) {
                connection = createConnection();
                try {
                    initializeDatabase();
                } catch (RuntimeException ex) {
                    closeConnection();
                    throw ex;
                }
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

    /**
     * Executes an action within a transaction on {@code conn}, preserving any outer/nested transaction.
     */
    public static <T> T executeInTransaction(Connection conn, Supplier<T> action) {
        if (conn == null) {
            throw new IllegalArgumentException("Database connection cannot be null.");
        }
        if (action == null) {
            throw new IllegalArgumentException("Transaction action cannot be null.");
        }
        boolean startedHere = beginTransactionIfNeeded(conn);
        try {
            T result = action.get();
            commitIfStarted(conn, startedHere);
            return result;
        } catch (RuntimeException ex) {
            rollbackIfStarted(conn, startedHere);
            throw ex;
        } catch (SQLException ex) {
            rollbackIfStarted(conn, startedHere);
            throw new IllegalStateException("Database transaction failed: " + ex.getMessage(), ex);
        } finally {
            restoreAutoCommit(conn, startedHere);
        }
    }

    /**
     * Starts a transaction only if auto-commit is currently enabled; returns true if this call owns it.
     */
    public static boolean beginTransactionIfNeeded(Connection conn) {
        try {
            boolean original = conn.getAutoCommit();
            if (original) {
                conn.setAutoCommit(false);
            }
            return original;
        } catch (SQLException e) {
            throw new IllegalStateException("Failed to start database transaction.", e);
        }
    }

    /**
     * Commits only if this call started the transaction.
     */
    public static void commitIfStarted(Connection conn, boolean startedHere) throws SQLException {
        if (startedHere) {
            conn.commit();
        }
    }

    /**
     * Rolls back only if this call started the transaction.
     */
    public static void rollbackIfStarted(Connection conn, boolean startedHere) {
        if (startedHere) {
            try {
                conn.rollback();
            } catch (SQLException ignored) {
                // Preserve primary failure.
            }
        }
    }

    /**
     * Restores auto-commit only if this call disabled it.
     */
    public static void restoreAutoCommit(Connection conn, boolean startedHere) {
        if (startedHere) {
            try {
                conn.setAutoCommit(true);
            } catch (SQLException ignored) {
                // Best-effort restore.
            }
        }
    }

    static void setNullableString(PreparedStatement pstmt, int index, String value) throws SQLException {
        if (value != null && !value.isBlank()) {
            pstmt.setString(index, value.trim());
        } else {
            pstmt.setNull(index, Types.VARCHAR);
        }
    }

    static LocalDateTime parseDateTime(String value) {
        return (value != null && !value.isBlank()) ? LocalDateTime.parse(value) : null;
    }

    static Path resolveDefaultDatabasePath(String localAppData, String userHome) {
        if (localAppData != null && !localAppData.isBlank()) {
            return Path.of(localAppData.trim(), APP_DATA_DIR_NAME, DB_FILE_NAME);
        }
        String fallbackHome = (userHome != null && !userHome.isBlank()) ? userHome.trim() : ".";
        return Path.of(fallbackHome, ".cybershield", DB_FILE_NAME);
    }

    static String resolveDatabaseUrl(String configuredUrl, String localAppData, String userHome) {
        if (configuredUrl != null && !configuredUrl.isBlank()) {
            return configuredUrl.trim();
        }
        Path dbPath = resolveDefaultDatabasePath(localAppData, userHome).toAbsolutePath();
        return SQLITE_PREFIX + dbPath;
    }

    private static void ensureParentDirectoryExists(String targetUrl) {
        if (targetUrl == null || !targetUrl.startsWith(SQLITE_PREFIX)) {
            return;
        }
        String pathPart = targetUrl.substring(SQLITE_PREFIX.length()).trim();
        if (pathPart.isEmpty() || pathPart.startsWith(":memory:") || pathPart.startsWith("file:")) {
            return;
        }
        Path parent = Path.of(pathPart).toAbsolutePath().getParent();
        if (parent != null) {
            try {
                Files.createDirectories(parent);
            } catch (IOException e) {
                throw new IllegalStateException("Failed to create database directory: " + parent, e);
            }
        }
    }

    private Connection createConnection() {
        String configuredUrl = System.getProperty(DB_URL_PROPERTY);
        String targetUrl = resolveDatabaseUrl(
                configuredUrl, System.getenv(LOCALAPPDATA_ENV), System.getProperty("user.home"));
        ensureParentDirectoryExists(targetUrl);
        try {
            Connection conn = DriverManager.getConnection(targetUrl);
            try (Statement stmt = conn.createStatement()) {
                stmt.execute("PRAGMA foreign_keys = ON");
                stmt.execute("PRAGMA busy_timeout = " + BUSY_TIMEOUT_MS);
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

        boolean startedHere = beginTransactionIfNeeded(conn);
        try (Statement stmt = conn.createStatement()) {
            stmt.execute("PRAGMA foreign_keys = ON");
            stmt.execute("PRAGMA busy_timeout = " + BUSY_TIMEOUT_MS);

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
                        completed_by_user_id INTEGER,
                        FOREIGN KEY (incident_id) REFERENCES incidents(incident_id) ON DELETE CASCADE,
                        FOREIGN KEY (analyst_id) REFERENCES users(user_id) ON DELETE RESTRICT,
                        FOREIGN KEY (completed_by_user_id) REFERENCES users(user_id) ON DELETE SET NULL
                    )
                    """);

            migrateInvestigationsTable(conn);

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
            stmt.execute("CREATE INDEX IF NOT EXISTS idx_investigations_completed_by ON investigations(completed_by_user_id)");
            stmt.execute("CREATE INDEX IF NOT EXISTS idx_audit_logs_user_id ON audit_logs(user_id)");
            stmt.execute("CREATE INDEX IF NOT EXISTS idx_audit_logs_action ON audit_logs(action)");

            bootstrapInitialAdminIfConfigured(conn);

            commitIfStarted(conn, startedHere);
        } catch (SQLException e) {
            rollbackIfStarted(conn, startedHere);
            throw new IllegalStateException("Failed to initialize CyberShield database schema.", e);
        } catch (RuntimeException e) {
            rollbackIfStarted(conn, startedHere);
            throw e;
        } finally {
            restoreAutoCommit(conn, startedHere);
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

    private void migrateInvestigationsTable(Connection conn) throws SQLException {
        if (hasColumn(conn, "investigations", "completed_by_user_id")) {
            return;
        }
        try (Statement stmt = conn.createStatement()) {
            stmt.execute(
                    "ALTER TABLE investigations ADD COLUMN completed_by_user_id INTEGER "
                            + "REFERENCES users(user_id) ON DELETE SET NULL");
        }
    }

    private boolean hasColumn(Connection conn, String tableName, String columnName) throws SQLException {
        try (Statement stmt = conn.createStatement();
             ResultSet rs = stmt.executeQuery("PRAGMA table_info(" + tableName + ")")) {
            while (rs.next()) {
                if (columnName.equalsIgnoreCase(rs.getString("name"))) {
                    return true;
                }
            }
            return false;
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
