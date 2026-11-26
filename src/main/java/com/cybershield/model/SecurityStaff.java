package com.cybershield.model;

import com.cybershield.enums.UserRole;
import java.time.LocalDateTime;

/**
 * Abstract base class for internal security personnel (Admin and SecurityAnalyst).
 */
public abstract class SecurityStaff extends User {

    private int staffId;
    private String department;

    protected SecurityStaff() {
        super();
    }

    protected SecurityStaff(UserRole role) {
        super(role);
    }

    /**
     * Protected constructor for subclass initialization while keeping fields private.
     */
    protected SecurityStaff(int personId, String fullName, String email, String contactNumber,
                            String username, String passwordHash, UserRole role,
                            int staffId, String department) {
        this(personId, fullName, email, contactNumber, username, passwordHash, role,
                true, LocalDateTime.now(), null, staffId, department);
    }

    /**
     * Protected hydration constructor for reconstructing persisted SecurityStaff instances.
     */
    protected SecurityStaff(int personId, String fullName, String email, String contactNumber,
                            String username, String passwordHash, UserRole role,
                            boolean isActive, LocalDateTime createdAt, LocalDateTime lastLoginAt,
                            int staffId, String department) {
        super(personId, fullName, email, contactNumber, username, passwordHash, role,
                isActive, createdAt, lastLoginAt);
        if (staffId < 0) {
            throw new IllegalArgumentException("Staff ID cannot be negative.");
        }
        this.staffId = staffId;
        setDept(department);
    }

    public int getStaffId() {
        return staffId;
    }

    public String getDepartment() {
        return department;
    }

    private void setDept(String department) {
        if (department == null || department.isBlank()) {
            throw new IllegalArgumentException("Department cannot be null or blank.");
        }
        this.department = department.trim();
    }

    /**
     * Publicly updates the staff member's department.
     */
    public void updateDept(String department) {
        setDept(department);
    }
}
