package com.cybershield.model;

import com.cybershield.enums.UserRole;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Represents a system administrator with user management and audit oversight responsibilities.
 */
public class Admin extends SecurityStaff {

    private final List<AuditLog> sessionAuditLogs = new ArrayList<>();
    private final Map<String, String> systemSettings = new LinkedHashMap<>();

    public Admin() {
        super(UserRole.ADMIN);
        initializeDefaultSettings();
    }

    /**
     * Controlled hydration constructor for DAO ResultSet mapping and admin creation.
     */
    public Admin(int personId, String fullName, String email, String contactNumber,
                 String username, String passwordHash, boolean isActive,
                 LocalDateTime createdAt, LocalDateTime lastLoginAt,
                 int staffId, String department) {
        super(personId, fullName, email, contactNumber, username, passwordHash,
                UserRole.ADMIN, isActive, createdAt, lastLoginAt, staffId, department);
        initializeDefaultSettings();
    }

    /**
     * Validates active ADMIN authority for user management and records a domain audit entry.
     */
    public void manageUsers() {
        requireActiveAdmin();
        sessionAuditLogs.add(new AuditLog(
                0,
                getPersonId(),
                "ADMIN_MANAGE_USERS",
                "Validated administrator authorization for user management.",
                LocalDateTime.now()));
    }

    /**
     * Validates active ADMIN authority, ensures system configuration defaults exist,
     * and records a domain audit entry without accessing the database.
     */
    public void manageSystemSettings() {
        requireActiveAdmin();
        initializeDefaultSettings();
        sessionAuditLogs.add(new AuditLog(
                0,
                getPersonId(),
                "ADMIN_MANAGE_SETTINGS",
                "Verified system configuration settings (" + systemSettings.size() + " entries).",
                LocalDateTime.now()));
    }

    /**
     * Returns an unmodifiable view of domain audit log entries recorded in this admin session.
     */
    public List<AuditLog> viewAuditLogs() {
        requireActiveAdmin();
        return Collections.unmodifiableList(sessionAuditLogs);
    }

    /**
     * Synchronizes audit log entries retrieved by AuditService into this admin's domain view.
     */
    public void syncAuditLogs(List<AuditLog> logs) {
        requireActiveAdmin();
        sessionAuditLogs.clear();
        if (logs != null) {
            sessionAuditLogs.addAll(logs);
        }
    }

    /**
     * Returns an unmodifiable snapshot of in-memory system settings.
     */
    public Map<String, String> getSystemSettingsSnapshot() {
        requireActiveAdmin();
        return Collections.unmodifiableMap(systemSettings);
    }

    private void requireActiveAdmin() {
        if (!hasRole(UserRole.ADMIN)) {
            throw new SecurityException("User does not hold the ADMIN role.");
        }
        if (!isActive()) {
            throw new SecurityException("Inactive admin accounts cannot perform administrative actions.");
        }
    }

    private void initializeDefaultSettings() {
        systemSettings.putIfAbsent("risk.threshold.high", "50");
        systemSettings.putIfAbsent("risk.threshold.critical", "75");
        systemSettings.putIfAbsent("password.algorithm", "PBKDF2WithHmacSHA256");
    }
}
