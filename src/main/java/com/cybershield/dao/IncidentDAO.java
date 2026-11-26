package com.cybershield.dao;

import com.cybershield.enums.IncidentStatus;
import com.cybershield.enums.Severity;
import com.cybershield.model.Incident;
import com.cybershield.model.MalwareIncident;
import com.cybershield.model.PhishingIncident;
import com.cybershield.model.UnauthorizedAccessIncident;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.sql.Types;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * Data Access Object for persisting and querying Incident subtypes in SQLite.
 */
public class IncidentDAO {

    private static final String BASE_SELECT = """
            SELECT incident_id, incident_type, title, description, status, severity,
                   reported_at, source_address, affected_asset, risk_score, reported_by,
                   sender_email, suspicious_url, email_subject,
                   malware_name, malware_type, infected_file_path,
                   access_type, target_resource, attempted_by
            FROM incidents
            """;

    private final Connection connection;

    public IncidentDAO() {
        this(new DatabaseConnection().getConnection());
    }

    /**
     * Overloaded constructor for sharing an existing managed SQLite connection.
     */
    public IncidentDAO(Connection connection) {
        if (connection == null) {
            throw new IllegalArgumentException("Database connection cannot be null.");
        }
        this.connection = connection;
    }

    /**
     * Inserts a new incident without explicit reporter linkage (Option A default).
     */
    public boolean saveIncident(Incident incident) {
        return saveIncident(incident, null);
    }

    /**
     * Inserts a new incident linked at the persistence layer to the reporting user_id (Option A).
     */
    public boolean saveIncident(Incident incident, Integer reportedByUserId) {
        validateIncidentForPersistence(incident);
        if (reportedByUserId != null && reportedByUserId <= 0) {
            throw new IllegalArgumentException("Reporting user ID must be positive when provided.");
        }

        String sql = """
                INSERT INTO incidents (
                    incident_type, title, description, status, severity, reported_at,
                    source_address, affected_asset, risk_score, reported_by,
                    sender_email, suspicious_url, email_subject,
                    malware_name, malware_type, infected_file_path,
                    access_type, target_resource, attempted_by
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """;
        boolean startedHere = DatabaseConnection.beginTransactionIfNeeded(connection);
        try (PreparedStatement pstmt = connection.prepareStatement(sql, Statement.RETURN_GENERATED_KEYS)) {
            bindIncidentInsert(pstmt, incident, reportedByUserId);
            int affected = pstmt.executeUpdate();
            if (affected > 0) {
                try (ResultSet keys = pstmt.getGeneratedKeys()) {
                    if (keys.next()) {
                        incident.assignGeneratedId(keys.getInt(1));
                    }
                }
                DatabaseConnection.commitIfStarted(connection, startedHere);
                return true;
            }
            DatabaseConnection.rollbackIfStarted(connection, startedHere);
            return false;
        } catch (SQLException e) {
            DatabaseConnection.rollbackIfStarted(connection, startedHere);
            throw new IllegalStateException("Failed to save incident: " + e.getMessage(), e);
        } finally {
            DatabaseConnection.restoreAutoCommit(connection, startedHere);
        }
    }

    /**
     * Updates an existing incident record identified by incidentId.
     */
    public boolean updateIncident(Incident incident) {
        validateIncidentForPersistence(incident);
        if (incident.getIncidentId() <= 0) {
            throw new IllegalArgumentException("Incident ID must be positive when updating.");
        }
        String sql = """
                UPDATE incidents
                SET incident_type = ?, title = ?, description = ?, status = ?, severity = ?,
                    source_address = ?, affected_asset = ?, risk_score = ?,
                    sender_email = ?, suspicious_url = ?, email_subject = ?,
                    malware_name = ?, malware_type = ?, infected_file_path = ?,
                    access_type = ?, target_resource = ?, attempted_by = ?
                WHERE incident_id = ?
                """;
        try (PreparedStatement pstmt = connection.prepareStatement(sql)) {
            int idx = bindCommonIncidentFields(pstmt, incident, 1, false);
            idx = bindSubtypeFields(pstmt, incident, idx);
            pstmt.setInt(idx, incident.getIncidentId());
            return pstmt.executeUpdate() > 0;
        } catch (SQLException e) {
            throw new IllegalStateException("Failed to update incident ID " + incident.getIncidentId() + ": " + e.getMessage(), e);
        }
    }

    /**
     * Deletes an incident by incident_id.
     */
    public boolean deleteIncident(int incidentId) {
        if (incidentId <= 0) {
            throw new IllegalArgumentException("Incident ID must be positive.");
        }
        String sql = "DELETE FROM incidents WHERE incident_id = ?";
        try (PreparedStatement pstmt = connection.prepareStatement(sql)) {
            pstmt.setInt(1, incidentId);
            return pstmt.executeUpdate() > 0;
        } catch (SQLException e) {
            throw new IllegalStateException("Failed to delete incident ID " + incidentId + ": " + e.getMessage(), e);
        }
    }

    /**
     * Finds an incident by primary key incident_id, returning null if not found.
     */
    public Incident findIncidentById(int id) {
        if (id <= 0) {
            throw new IllegalArgumentException("Incident ID must be positive.");
        }
        String sql = BASE_SELECT + " WHERE incident_id = ?";
        try (PreparedStatement pstmt = connection.prepareStatement(sql)) {
            pstmt.setInt(1, id);
            try (ResultSet rs = pstmt.executeQuery()) {
                return rs.next() ? mapResultSet(rs) : null;
            }
        } catch (SQLException e) {
            throw new IllegalStateException("Failed to find incident ID " + id + ": " + e.getMessage(), e);
        }
    }

    /**
     * Retrieves all incidents ordered from newest to oldest.
     */
    public List<Incident> findAllIncidents() {
        String sql = BASE_SELECT + " ORDER BY reported_at DESC, incident_id DESC";
        return queryIncidentList(sql, pstmt -> {});
    }

    /**
     * Retrieves all incidents matching the given severity level.
     */
    public List<Incident> findBySeverity(Severity severity) {
        if (severity == null) {
            throw new IllegalArgumentException("Severity cannot be null.");
        }
        String sql = BASE_SELECT + " WHERE severity = ? ORDER BY reported_at DESC, incident_id DESC";
        return queryIncidentList(sql, pstmt -> pstmt.setString(1, severity.name()));
    }

    /**
     * Retrieves all incidents matching the given lifecycle status.
     */
    public List<Incident> findByStatus(IncidentStatus status) {
        if (status == null) {
            throw new IllegalArgumentException("Incident status cannot be null.");
        }
        String sql = BASE_SELECT + " WHERE status = ? ORDER BY reported_at DESC, incident_id DESC";
        return queryIncidentList(sql, pstmt -> pstmt.setString(1, status.name()));
    }

    /**
     * Retrieves all incidents submitted by the specified reporting user (Option A ownership).
     */
    public List<Incident> findByReporterId(int userId) {
        if (userId <= 0) {
            throw new IllegalArgumentException("Reporter user ID must be positive.");
        }
        String sql = BASE_SELECT + " WHERE reported_by = ? ORDER BY reported_at DESC, incident_id DESC";
        return queryIncidentList(sql, pstmt -> pstmt.setInt(1, userId));
    }

    /**
     * Searches incidents using case-insensitive partial matching against title via PreparedStatement.
     */
    public List<Incident> findByTitleContaining(String titleQuery) {
        if (titleQuery == null || titleQuery.isBlank()) {
            return findAllIncidents();
        }
        String sql = BASE_SELECT + " WHERE LOWER(title) LIKE ? ESCAPE '\\' ORDER BY reported_at DESC, incident_id DESC";
        String likePattern = "%" + escapeLikePattern(titleQuery.trim().toLowerCase(Locale.ROOT)) + "%";
        return queryIncidentList(sql, pstmt -> pstmt.setString(1, likePattern));
    }

    /**
     * Searches incidents owned by a specific reporter using case-insensitive partial title matching.
     */
    public List<Incident> findByTitleContainingAndReporterId(String titleQuery, int userId) {
        if (userId <= 0) {
            throw new IllegalArgumentException("Reporter user ID must be positive.");
        }
        if (titleQuery == null || titleQuery.isBlank()) {
            return findByReporterId(userId);
        }
        String sql = BASE_SELECT
                + " WHERE reported_by = ? AND LOWER(title) LIKE ? ESCAPE '\\'"
                + " ORDER BY reported_at DESC, incident_id DESC";
        String likePattern = "%" + escapeLikePattern(titleQuery.trim().toLowerCase(Locale.ROOT)) + "%";
        return queryIncidentList(sql, pstmt -> {
            pstmt.setInt(1, userId);
            pstmt.setString(2, likePattern);
        });
    }

    private Incident mapResultSet(ResultSet rs) throws SQLException {
        int id = rs.getInt("incident_id");
        String type = rs.getString("incident_type");
        String title = rs.getString("title");
        String description = rs.getString("description");
        IncidentStatus status = IncidentStatus.valueOf(rs.getString("status"));
        Severity severity = Severity.valueOf(rs.getString("severity"));
        LocalDateTime reportedAt = DatabaseConnection.parseDateTime(rs.getString("reported_at"));
        String sourceAddress = rs.getString("source_address");
        String affectedAsset = rs.getString("affected_asset");
        int riskScore = rs.getInt("risk_score");

        return switch (type) {
            case "PHISHING" -> new PhishingIncident(
                    id, title, description, status, severity, reportedAt,
                    sourceAddress, affectedAsset, riskScore,
                    rs.getString("sender_email"),
                    rs.getString("suspicious_url"),
                    rs.getString("email_subject"));
            case "MALWARE" -> new MalwareIncident(
                    id, title, description, status, severity, reportedAt,
                    sourceAddress, affectedAsset, riskScore,
                    rs.getString("malware_name"),
                    rs.getString("malware_type"),
                    rs.getString("infected_file_path"));
            case "UNAUTHORIZED_ACCESS" -> new UnauthorizedAccessIncident(
                    id, title, description, status, severity, reportedAt,
                    sourceAddress, affectedAsset, riskScore,
                    rs.getString("access_type"),
                    rs.getString("target_resource"),
                    rs.getString("attempted_by"));
            default -> throw new IllegalStateException("Unknown incident type in database: " + type);
        };
    }

    private void bindIncidentInsert(PreparedStatement pstmt, Incident incident, Integer reportedByUserId)
            throws SQLException {
        int idx = bindCommonIncidentFields(pstmt, incident, 1, true);
        if (reportedByUserId != null) {
            pstmt.setInt(idx++, reportedByUserId);
        } else {
            pstmt.setNull(idx++, Types.INTEGER);
        }
        bindSubtypeFields(pstmt, incident, idx);
    }

    private int bindCommonIncidentFields(PreparedStatement pstmt, Incident incident, int startIdx, boolean includeReportedAt)
            throws SQLException {
        int idx = startIdx;
        pstmt.setString(idx++, incident.getIncidentType());
        pstmt.setString(idx++, incident.getTitle());
        pstmt.setString(idx++, incident.getDescription());
        pstmt.setString(idx++, incident.getStatus().name());
        pstmt.setString(idx++, incident.getSeverity().name());
        if (includeReportedAt) {
            LocalDateTime reportedAt = (incident.getReportedAt() != null) ? incident.getReportedAt() : LocalDateTime.now();
            pstmt.setString(idx++, reportedAt.toString());
        }
        DatabaseConnection.setNullableString(pstmt, idx++, incident.getSourceAddress());
        DatabaseConnection.setNullableString(pstmt, idx++, incident.getAffectedAsset());
        pstmt.setInt(idx++, incident.getRiskScore());
        return idx;
    }

    private int bindSubtypeFields(PreparedStatement pstmt, Incident incident, int startIdx) throws SQLException {
        int idx = startIdx;
        if (incident instanceof PhishingIncident phishing) {
            DatabaseConnection.setNullableString(pstmt, idx++, phishing.getSenderEmail());
            DatabaseConnection.setNullableString(pstmt, idx++, phishing.getSuspiciousUrl());
            DatabaseConnection.setNullableString(pstmt, idx++, phishing.getEmailSubject());
        } else {
            setNullVarchars(pstmt, idx, 3);
            idx += 3;
        }

        if (incident instanceof MalwareIncident malware) {
            DatabaseConnection.setNullableString(pstmt, idx++, malware.getMalwareName());
            DatabaseConnection.setNullableString(pstmt, idx++, malware.getMalwareType());
            DatabaseConnection.setNullableString(pstmt, idx++, malware.getInfectedFilePath());
        } else {
            setNullVarchars(pstmt, idx, 3);
            idx += 3;
        }

        if (incident instanceof UnauthorizedAccessIncident unauth) {
            DatabaseConnection.setNullableString(pstmt, idx++, unauth.getAccessType());
            DatabaseConnection.setNullableString(pstmt, idx++, unauth.getTargetResource());
            DatabaseConnection.setNullableString(pstmt, idx++, unauth.getAttemptedBy());
        } else {
            setNullVarchars(pstmt, idx, 3);
            idx += 3;
        }
        return idx;
    }

    private List<Incident> queryIncidentList(String sql, StatementBinder binder) {
        List<Incident> incidents = new ArrayList<>();
        try (PreparedStatement pstmt = connection.prepareStatement(sql)) {
            binder.bind(pstmt);
            try (ResultSet rs = pstmt.executeQuery()) {
                while (rs.next()) {
                    incidents.add(mapResultSet(rs));
                }
            }
            return incidents;
        } catch (SQLException e) {
            throw new IllegalStateException("Failed to query incidents: " + e.getMessage(), e);
        }
    }

    private void validateIncidentForPersistence(Incident incident) {
        if (incident == null) {
            throw new IllegalArgumentException("Incident cannot be null.");
        }
        if (incident.getTitle() == null || incident.getTitle().isBlank()) {
            throw new IllegalArgumentException("Incident title is required.");
        }
        if (incident.getDescription() == null || incident.getDescription().isBlank()) {
            throw new IllegalArgumentException("Incident description is required.");
        }
        if (incident.getStatus() == null || incident.getSeverity() == null) {
            throw new IllegalArgumentException("Incident status and severity are required.");
        }
    }

    private static void setNullVarchars(PreparedStatement pstmt, int startIndex, int count) throws SQLException {
        for (int i = 0; i < count; i++) {
            pstmt.setNull(startIndex + i, Types.VARCHAR);
        }
    }

    private static String escapeLikePattern(String value) {
        return value
                .replace("\\", "\\\\")
                .replace("%", "\\%")
                .replace("_", "\\_");
    }

    @FunctionalInterface
    private interface StatementBinder {
        void bind(PreparedStatement pstmt) throws SQLException;
    }
}
