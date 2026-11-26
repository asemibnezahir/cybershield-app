package com.cybershield.dao;

import com.cybershield.model.AuditLog;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.sql.Types;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;

/**
 * Data Access Object for persisting and querying AuditLog entries in SQLite.
 */
public class AuditLogDAO {

    private static final String BASE_SELECT = """
            SELECT log_id, user_id, action, details, timestamp
            FROM audit_logs
            """;

    private final Connection connection;

    public AuditLogDAO() {
        this(new DatabaseConnection().getConnection());
    }

    /**
     * Overloaded constructor for sharing an existing managed SQLite connection.
     */
    public AuditLogDAO(Connection connection) {
        if (connection == null) {
            throw new IllegalArgumentException("Database connection cannot be null.");
        }
        this.connection = connection;
    }

    /**
     * Persists a new audit log entry and assigns the generated log_id.
     */
    public boolean saveLog(AuditLog log) {
        if (log == null) {
            throw new IllegalArgumentException("AuditLog cannot be null.");
        }
        if (log.getAction() == null || log.getAction().isBlank()) {
            throw new IllegalArgumentException("Audit action cannot be null or blank.");
        }

        String sql = "INSERT INTO audit_logs (user_id, action, details, timestamp) VALUES (?, ?, ?, ?)";
        boolean originalAutoCommit = beginTransactionIfNeeded();
        try (PreparedStatement pstmt = connection.prepareStatement(sql, Statement.RETURN_GENERATED_KEYS)) {
            if (log.getUserId() > 0) {
                pstmt.setInt(1, log.getUserId());
            } else {
                pstmt.setNull(1, Types.INTEGER);
            }
            pstmt.setString(2, log.getAction().trim());
            if (log.getDetails() != null && !log.getDetails().isBlank()) {
                pstmt.setString(3, log.getDetails().trim());
            } else {
                pstmt.setNull(3, Types.VARCHAR);
            }
            LocalDateTime ts = (log.getTimestamp() != null) ? log.getTimestamp() : LocalDateTime.now();
            pstmt.setString(4, ts.toString());

            int affected = pstmt.executeUpdate();
            if (affected > 0) {
                try (ResultSet keys = pstmt.getGeneratedKeys()) {
                    if (keys.next()) {
                        log.assignGeneratedId(keys.getInt(1));
                    }
                }
                commitIfStarted(originalAutoCommit);
                return true;
            }
            rollbackIfStarted(originalAutoCommit);
            return false;
        } catch (SQLException e) {
            rollbackIfStarted(originalAutoCommit);
            throw new IllegalStateException("Failed to save audit log: " + e.getMessage(), e);
        } finally {
            restoreAutoCommit(originalAutoCommit);
        }
    }

    /**
     * Retrieves all audit logs ordered from newest to oldest.
     */
    public List<AuditLog> findAllLogs() {
        String sql = BASE_SELECT + " ORDER BY timestamp DESC, log_id DESC";
        return queryLogs(sql, pstmt -> {});
    }

    /**
     * Retrieves all audit logs associated with a specific user_id.
     */
    public List<AuditLog> findLogsByUser(int userId) {
        if (userId <= 0) {
            throw new IllegalArgumentException("User ID must be positive.");
        }
        String sql = BASE_SELECT + " WHERE user_id = ? ORDER BY timestamp DESC, log_id DESC";
        return queryLogs(sql, pstmt -> pstmt.setInt(1, userId));
    }

    /**
     * Retrieves all audit logs matching the given action name.
     */
    public List<AuditLog> findLogsByAction(String action) {
        if (action == null || action.isBlank()) {
            throw new IllegalArgumentException("Audit action cannot be null or blank.");
        }
        String sql = BASE_SELECT + " WHERE action = ? ORDER BY timestamp DESC, log_id DESC";
        return queryLogs(sql, pstmt -> pstmt.setString(1, action.trim()));
    }

    private AuditLog mapResultSet(ResultSet rs) throws SQLException {
        int logId = rs.getInt("log_id");
        int userId = rs.getInt("user_id");
        String action = rs.getString("action");
        String details = rs.getString("details");
        LocalDateTime timestamp = parseDateTime(rs.getString("timestamp"));
        return new AuditLog(logId, userId, action, details, timestamp);
    }

    private List<AuditLog> queryLogs(String sql, StatementBinder binder) {
        List<AuditLog> logs = new ArrayList<>();
        try (PreparedStatement pstmt = connection.prepareStatement(sql)) {
            binder.bind(pstmt);
            try (ResultSet rs = pstmt.executeQuery()) {
                while (rs.next()) {
                    logs.add(mapResultSet(rs));
                }
            }
            return logs;
        } catch (SQLException e) {
            throw new IllegalStateException("Failed to query audit logs: " + e.getMessage(), e);
        }
    }

    private static LocalDateTime parseDateTime(String value) {
        return (value != null && !value.isBlank()) ? LocalDateTime.parse(value) : null;
    }

    private boolean beginTransactionIfNeeded() {
        try {
            boolean original = connection.getAutoCommit();
            if (original) {
                connection.setAutoCommit(false);
            }
            return original;
        } catch (SQLException e) {
            throw new IllegalStateException("Failed to start database transaction.", e);
        }
    }

    private void commitIfStarted(boolean originalAutoCommit) throws SQLException {
        if (originalAutoCommit) {
            connection.commit();
        }
    }

    private void rollbackIfStarted(boolean originalAutoCommit) {
        if (originalAutoCommit) {
            try {
                connection.rollback();
            } catch (SQLException ignored) {
                // Preserve primary failure.
            }
        }
    }

    private void restoreAutoCommit(boolean originalAutoCommit) {
        if (originalAutoCommit) {
            try {
                connection.setAutoCommit(true);
            } catch (SQLException ignored) {
                // Best-effort restore.
            }
        }
    }

    @FunctionalInterface
    private interface StatementBinder {
        void bind(PreparedStatement pstmt) throws SQLException;
    }
}
