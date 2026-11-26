package com.cybershield.dao;

import com.cybershield.enums.UserRole;
import com.cybershield.model.Admin;
import com.cybershield.model.Reporter;
import com.cybershield.model.SecurityAnalyst;
import com.cybershield.model.SecurityStaff;
import com.cybershield.model.User;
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
 * Data Access Object for persisting and retrieving User entities in SQLite.
 */
public class UserDAO {

    private static final String BASE_SELECT = """
            SELECT user_id, full_name, email, contact_number, username, password_hash,
                   role, is_active, created_at, last_login_at, staff_id, department, organization_name
            FROM users
            """;

    private final Connection connection;

    public UserDAO() {
        this(new DatabaseConnection().getConnection());
    }

    /**
     * Overloaded constructor for sharing an existing managed SQLite connection.
     */
    public UserDAO(Connection connection) {
        if (connection == null) {
            throw new IllegalArgumentException("Database connection cannot be null.");
        }
        this.connection = connection;
    }

    /**
     * Inserts a new user into the database and assigns the generated user_id.
     */
    public boolean saveUser(User user) {
        validateUserForPersistence(user);
        String sql = """
                INSERT INTO users (
                    full_name, email, contact_number, username, password_hash,
                    role, is_active, created_at, last_login_at, staff_id, department, organization_name
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """;
        boolean originalAutoCommit = beginTransactionIfNeeded();
        try (PreparedStatement pstmt = connection.prepareStatement(sql, Statement.RETURN_GENERATED_KEYS)) {
            bindUserFields(pstmt, user, false);
            int affected = pstmt.executeUpdate();
            if (affected > 0) {
                try (ResultSet keys = pstmt.getGeneratedKeys()) {
                    if (keys.next()) {
                        user.assignGeneratedId(keys.getInt(1));
                    }
                }
                commitIfStarted(originalAutoCommit);
                return true;
            }
            rollbackIfStarted(originalAutoCommit);
            return false;
        } catch (SQLException e) {
            rollbackIfStarted(originalAutoCommit);
            throw new IllegalStateException("Failed to save user: " + e.getMessage(), e);
        } finally {
            restoreAutoCommit(originalAutoCommit);
        }
    }

    /**
     * Updates an existing user record identified by personId.
     */
    public boolean updateUser(User user) {
        validateUserForPersistence(user);
        if (user.getPersonId() <= 0) {
            throw new IllegalArgumentException("User ID must be positive when updating.");
        }
        String sql = """
                UPDATE users
                SET full_name = ?, email = ?, contact_number = ?, username = ?, password_hash = ?,
                    role = ?, is_active = ?, last_login_at = ?, staff_id = ?, department = ?, organization_name = ?
                WHERE user_id = ?
                """;
        try (PreparedStatement pstmt = connection.prepareStatement(sql)) {
            bindUserFields(pstmt, user, true);
            return pstmt.executeUpdate() > 0;
        } catch (SQLException e) {
            throw new IllegalStateException("Failed to update user ID " + user.getPersonId() + ": " + e.getMessage(), e);
        }
    }

    /**
     * Deletes a user by user_id.
     */
    public boolean deleteUser(int userId) {
        if (userId <= 0) {
            throw new IllegalArgumentException("User ID must be positive.");
        }
        String sql = "DELETE FROM users WHERE user_id = ?";
        try (PreparedStatement pstmt = connection.prepareStatement(sql)) {
            pstmt.setInt(1, userId);
            return pstmt.executeUpdate() > 0;
        } catch (SQLException e) {
            throw new IllegalStateException("Failed to delete user ID " + userId + ": " + e.getMessage(), e);
        }
    }

    /**
     * Finds a user by primary key user_id, returning null if not found.
     */
    public User findUserById(int userId) {
        if (userId <= 0) {
            throw new IllegalArgumentException("User ID must be positive.");
        }
        String sql = BASE_SELECT + " WHERE user_id = ?";
        try (PreparedStatement pstmt = connection.prepareStatement(sql)) {
            pstmt.setInt(1, userId);
            try (ResultSet rs = pstmt.executeQuery()) {
                return rs.next() ? mapResultSet(rs) : null;
            }
        } catch (SQLException e) {
            throw new IllegalStateException("Failed to find user by ID " + userId + ": " + e.getMessage(), e);
        }
    }

    /**
     * Finds a user by unique username, returning null if not found.
     */
    public User findUserByUsername(String username) {
        if (username == null || username.isBlank()) {
            throw new IllegalArgumentException("Username cannot be null or blank.");
        }
        String sql = BASE_SELECT + " WHERE username = ?";
        try (PreparedStatement pstmt = connection.prepareStatement(sql)) {
            pstmt.setString(1, username.trim());
            try (ResultSet rs = pstmt.executeQuery()) {
                return rs.next() ? mapResultSet(rs) : null;
            }
        } catch (SQLException e) {
            throw new IllegalStateException("Failed to find user by username: " + e.getMessage(), e);
        }
    }

    /**
     * Retrieves all persisted users ordered by user_id ascending.
     */
    public List<User> findAllUsers() {
        String sql = BASE_SELECT + " ORDER BY user_id ASC";
        List<User> users = new ArrayList<>();
        try (PreparedStatement pstmt = connection.prepareStatement(sql);
             ResultSet rs = pstmt.executeQuery()) {
            while (rs.next()) {
                users.add(mapResultSet(rs));
            }
            return users;
        } catch (SQLException e) {
            throw new IllegalStateException("Failed to list users: " + e.getMessage(), e);
        }
    }

    private User mapResultSet(ResultSet rs) throws SQLException {
        int userId = rs.getInt("user_id");
        String fullName = rs.getString("full_name");
        String email = rs.getString("email");
        String contactNumber = rs.getString("contact_number");
        String username = rs.getString("username");
        String passwordHash = rs.getString("password_hash");
        UserRole role = UserRole.valueOf(rs.getString("role"));
        boolean active = rs.getInt("is_active") == 1;
        LocalDateTime createdAt = parseDateTime(rs.getString("created_at"));
        LocalDateTime lastLoginAt = parseDateTime(rs.getString("last_login_at"));

        switch (role) {
            case ADMIN -> {
                int staffId = rs.getInt("staff_id");
                String dept = nonBlankOrFallback(rs.getString("department"), "Administration");
                return new Admin(userId, fullName, email, contactNumber, username, passwordHash,
                        active, createdAt, lastLoginAt, staffId, dept);
            }
            case SECURITY_ANALYST -> {
                int staffId = rs.getInt("staff_id");
                String dept = nonBlankOrFallback(rs.getString("department"), "Security Operations");
                return new SecurityAnalyst(userId, fullName, email, contactNumber, username, passwordHash,
                        active, createdAt, lastLoginAt, staffId, dept);
            }
            case REPORTER -> {
                String orgName = nonBlankOrFallback(rs.getString("organization_name"), "External");
                return new Reporter(userId, fullName, email, contactNumber, username, passwordHash,
                        active, createdAt, lastLoginAt, orgName);
            }
            default -> throw new IllegalStateException("Unsupported user role: " + role);
        }
    }

    private void bindUserFields(PreparedStatement pstmt, User user, boolean isUpdate) throws SQLException {
        int idx = 1;
        pstmt.setString(idx++, user.getFullName());
        pstmt.setString(idx++, user.getEmail());
        pstmt.setString(idx++, user.getContactNumber());
        pstmt.setString(idx++, user.getUsername());
        pstmt.setString(idx++, user.getPasswordHash());
        pstmt.setString(idx++, user.getRole().name());
        pstmt.setInt(idx++, user.isActive() ? 1 : 0);

        if (!isUpdate) {
            LocalDateTime created = (user.getCreatedAt() != null) ? user.getCreatedAt() : LocalDateTime.now();
            pstmt.setString(idx++, created.toString());
        }

        if (user.getLastLoginAt() != null) {
            pstmt.setString(idx++, user.getLastLoginAt().toString());
        } else {
            pstmt.setNull(idx++, Types.VARCHAR);
        }

        if (user instanceof SecurityStaff staff) {
            if (staff.getStaffId() > 0) {
                pstmt.setInt(idx++, staff.getStaffId());
            } else {
                pstmt.setNull(idx++, Types.INTEGER);
            }
            setNullableString(pstmt, idx++, staff.getDepartment());
            pstmt.setNull(idx++, Types.VARCHAR);
        } else if (user instanceof Reporter reporter) {
            pstmt.setNull(idx++, Types.INTEGER);
            pstmt.setNull(idx++, Types.VARCHAR);
            setNullableString(pstmt, idx++, reporter.getOrganizationName());
        } else {
            pstmt.setNull(idx++, Types.INTEGER);
            pstmt.setNull(idx++, Types.VARCHAR);
            pstmt.setNull(idx++, Types.VARCHAR);
        }

        if (isUpdate) {
            pstmt.setInt(idx, user.getPersonId());
        }
    }

    private void validateUserForPersistence(User user) {
        if (user == null) {
            throw new IllegalArgumentException("User cannot be null.");
        }
        if (user.getFullName() == null || user.getFullName().isBlank()) {
            throw new IllegalArgumentException("User full name is required.");
        }
        if (user.getEmail() == null || user.getEmail().isBlank()) {
            throw new IllegalArgumentException("User email is required.");
        }
        if (user.getContactNumber() == null || user.getContactNumber().isBlank()) {
            throw new IllegalArgumentException("User contact number is required.");
        }
        if (user.getUsername() == null || user.getUsername().isBlank()) {
            throw new IllegalArgumentException("Username is required.");
        }
        if (user.getPasswordHash() == null || user.getPasswordHash().isBlank()) {
            throw new IllegalArgumentException("Password hash is required.");
        }
        if (user.getRole() == null) {
            throw new IllegalArgumentException("User role is required.");
        }
    }

    private static void setNullableString(PreparedStatement pstmt, int index, String value) throws SQLException {
        if (value != null && !value.isBlank()) {
            pstmt.setString(index, value.trim());
        } else {
            pstmt.setNull(index, Types.VARCHAR);
        }
    }

    private static LocalDateTime parseDateTime(String value) {
        return (value != null && !value.isBlank()) ? LocalDateTime.parse(value) : null;
    }

    private static String nonBlankOrFallback(String value, String fallback) {
        return (value != null && !value.isBlank()) ? value : fallback;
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
