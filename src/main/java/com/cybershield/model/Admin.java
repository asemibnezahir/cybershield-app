package com.cybershield.model;

import com.cybershield.enums.UserRole;
import java.time.LocalDateTime;
import java.util.List;

/**
 * Represents a system administrator with user management and audit oversight responsibilities.
 */
public class Admin extends SecurityStaff {

    public Admin() {
        super(UserRole.ADMIN);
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
    }

    /**
     * User management operations are coordinated by UserService to preserve layered architecture.
     */
    public void manageUsers() {
        if (!hasRole(UserRole.ADMIN)) {
            throw new IllegalStateException("User does not hold the ADMIN role.");
        }
        throw new UnsupportedOperationException(
                "User management operations are handled by UserService (Model does not access DAO).");
    }

    /**
     * System settings management requires service-layer orchestration.
     */
    public void manageSystemSettings() {
        if (!hasRole(UserRole.ADMIN)) {
            throw new IllegalStateException("User does not hold the ADMIN role.");
        }
        throw new UnsupportedOperationException(
                "System settings operations are handled by the Services layer.");
    }

    /**
     * Audit log retrieval is handled by AuditService to preserve layered architecture.
     */
    public List<AuditLog> viewAuditLogs() {
        if (!hasRole(UserRole.ADMIN)) {
            throw new IllegalStateException("User does not hold the ADMIN role.");
        }
        throw new UnsupportedOperationException(
                "Audit log retrieval is handled by AuditService (Model does not access DAO).");
    }
}
