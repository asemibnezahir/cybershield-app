package com.cybershield.dao;

import com.cybershield.model.Investigation;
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
 * Data Access Object for persisting and retrieving Investigation records in SQLite.
 */
public class InvestigationDAO {

    private static final String BASE_SELECT = """
            SELECT investigation_id, incident_id, analyst_id, findings, notes, started_at, completed_at
            FROM investigations
            """;

    private final Connection connection;

    public InvestigationDAO() {
        this(new DatabaseConnection().getConnection());
    }

    /**
     * Overloaded constructor for sharing an existing managed SQLite connection.
     */
    public InvestigationDAO(Connection connection) {
        if (connection == null) {
            throw new IllegalArgumentException("Database connection cannot be null.");
        }
        this.connection = connection;
    }

    /**
     * Inserts a new investigation record and assigns the generated investigation_id.
     */
    public boolean saveInvestigation(Investigation inv) {
        validateInvestigation(inv);
        String sql = """
                INSERT INTO investigations (incident_id, analyst_id, findings, notes, started_at, completed_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """;
        boolean originalAutoCommit = beginTransactionIfNeeded();
        try (PreparedStatement pstmt = connection.prepareStatement(sql, Statement.RETURN_GENERATED_KEYS)) {
            pstmt.setInt(1, inv.getIncidentId());
            pstmt.setInt(2, inv.getAnalystId());
            pstmt.setString(3, inv.getFindings() != null ? inv.getFindings() : "");
            pstmt.setString(4, inv.getNotes() != null ? inv.getNotes() : "");
            LocalDateTime startedAt = (inv.getStartedAt() != null) ? inv.getStartedAt() : LocalDateTime.now();
            pstmt.setString(5, startedAt.toString());
            if (inv.getCompletedAt() != null) {
                pstmt.setString(6, inv.getCompletedAt().toString());
            } else {
                pstmt.setNull(6, Types.VARCHAR);
            }

            int affected = pstmt.executeUpdate();
            if (affected > 0) {
                try (ResultSet keys = pstmt.getGeneratedKeys()) {
                    if (keys.next()) {
                        inv.assignGeneratedId(keys.getInt(1));
                    }
                }
                commitIfStarted(originalAutoCommit);
                return true;
            }
            rollbackIfStarted(originalAutoCommit);
            return false;
        } catch (SQLException e) {
            rollbackIfStarted(originalAutoCommit);
            throw new IllegalStateException("Failed to save investigation: " + e.getMessage(), e);
        } finally {
            restoreAutoCommit(originalAutoCommit);
        }
    }

    /**
     * Updates findings, notes, and completion timestamp for an existing investigation.
     */
    public boolean updateInvestigation(Investigation inv) {
        validateInvestigation(inv);
        if (inv.getInvestigationId() <= 0) {
            throw new IllegalArgumentException("Investigation ID must be positive when updating.");
        }
        String sql = """
                UPDATE investigations
                SET findings = ?, notes = ?, completed_at = ?
                WHERE investigation_id = ?
                """;
        try (PreparedStatement pstmt = connection.prepareStatement(sql)) {
            pstmt.setString(1, inv.getFindings() != null ? inv.getFindings() : "");
            pstmt.setString(2, inv.getNotes() != null ? inv.getNotes() : "");
            if (inv.getCompletedAt() != null) {
                pstmt.setString(3, inv.getCompletedAt().toString());
            } else {
                pstmt.setNull(3, Types.VARCHAR);
            }
            pstmt.setInt(4, inv.getInvestigationId());
            return pstmt.executeUpdate() > 0;
        } catch (SQLException e) {
            throw new IllegalStateException(
                    "Failed to update investigation ID " + inv.getInvestigationId() + ": " + e.getMessage(), e);
        }
    }

    /**
     * Finds an investigation by primary key investigation_id, returning null if not found.
     */
    public Investigation findInvestigationById(int id) {
        if (id <= 0) {
            throw new IllegalArgumentException("Investigation ID must be positive.");
        }
        String sql = BASE_SELECT + " WHERE investigation_id = ?";
        try (PreparedStatement pstmt = connection.prepareStatement(sql)) {
            pstmt.setInt(1, id);
            try (ResultSet rs = pstmt.executeQuery()) {
                return rs.next() ? mapResultSet(rs) : null;
            }
        } catch (SQLException e) {
            throw new IllegalStateException("Failed to find investigation ID " + id + ": " + e.getMessage(), e);
        }
    }

    /**
     * Finds the latest investigation associated with the specified incident_id.
     */
    public Investigation findByIncidentId(int incidentId) {
        if (incidentId <= 0) {
            throw new IllegalArgumentException("Incident ID must be positive.");
        }
        String sql = BASE_SELECT + " WHERE incident_id = ? ORDER BY investigation_id DESC LIMIT 1";
        try (PreparedStatement pstmt = connection.prepareStatement(sql)) {
            pstmt.setInt(1, incidentId);
            try (ResultSet rs = pstmt.executeQuery()) {
                return rs.next() ? mapResultSet(rs) : null;
            }
        } catch (SQLException e) {
            throw new IllegalStateException(
                    "Failed to find investigation for incident ID " + incidentId + ": " + e.getMessage(), e);
        }
    }

    /**
     * Retrieves all investigations ordered from newest to oldest.
     */
    public List<Investigation> findAllInvestigations() {
        String sql = BASE_SELECT + " ORDER BY started_at DESC, investigation_id DESC";
        List<Investigation> results = new ArrayList<>();
        try (PreparedStatement pstmt = connection.prepareStatement(sql);
             ResultSet rs = pstmt.executeQuery()) {
            while (rs.next()) {
                results.add(mapResultSet(rs));
            }
            return results;
        } catch (SQLException e) {
            throw new IllegalStateException("Failed to list investigations: " + e.getMessage(), e);
        }
    }

    private Investigation mapResultSet(ResultSet rs) throws SQLException {
        return new Investigation(
                rs.getInt("investigation_id"),
                rs.getInt("incident_id"),
                rs.getInt("analyst_id"),
                rs.getString("findings"),
                rs.getString("notes"),
                parseDateTime(rs.getString("started_at")),
                parseDateTime(rs.getString("completed_at")));
    }

    private void validateInvestigation(Investigation inv) {
        if (inv == null) {
            throw new IllegalArgumentException("Investigation cannot be null.");
        }
        if (inv.getIncidentId() <= 0) {
            throw new IllegalArgumentException("Investigation incidentId must be positive.");
        }
        if (inv.getAnalystId() <= 0) {
            throw new IllegalArgumentException("Investigation analystId must be positive.");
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
}
