package com.cybershield.model;

import com.cybershield.enums.UserRole;
import java.time.LocalDateTime;

/**
 * Abstract system user entity extending Person with authentication and role state.
 */
public abstract class User extends Person {

    private String username;
    private String passwordHash;
    private UserRole role;
    private boolean isActive;
    private LocalDateTime createdAt;
    private LocalDateTime lastLoginAt;

    protected User() {
        super();
        this.isActive = true;
        this.createdAt = LocalDateTime.now();
    }

    /**
     * Protected constructor allowing subclasses to assign their default role.
     */
    protected User(UserRole role) {
        this();
        setRole(role);
    }

    /**
     * Protected constructor for subclass initialization while keeping fields private.
     */
    protected User(int personId, String fullName, String email, String contactNumber,
                   String username, String passwordHash, UserRole role) {
        this(personId, fullName, email, contactNumber, username, passwordHash, role,
                true, LocalDateTime.now(), null);
    }

    /**
     * Protected hydration constructor for reconstructing persisted User instances in DAOs.
     */
    protected User(int personId, String fullName, String email, String contactNumber,
                   String username, String passwordHash, UserRole role,
                   boolean isActive, LocalDateTime createdAt, LocalDateTime lastLoginAt) {
        super(personId, fullName, email, contactNumber);
        setUsername(username);
        setPasswordHash(passwordHash);
        setRole(role);
        this.isActive = isActive;
        this.createdAt = (createdAt != null) ? createdAt : LocalDateTime.now();
        this.lastLoginAt = lastLoginAt;
    }

    public String getUsername() {
        return username;
    }

    private void setUsername(String username) {
        if (username == null || username.isBlank()) {
            throw new IllegalArgumentException("Username cannot be null or blank.");
        }
        this.username = username.trim();
    }

    public String getPasswordHash() {
        return passwordHash;
    }

    private void setPasswordHash(String hash) {
        if (hash == null || hash.isBlank()) {
            throw new IllegalArgumentException("Password hash cannot be null or blank.");
        }
        this.passwordHash = hash;
    }

    public UserRole getRole() {
        return role;
    }

    private void setRole(UserRole role) {
        if (role == null) {
            throw new IllegalArgumentException("User role cannot be null.");
        }
        this.role = role;
    }

    public boolean isActive() {
        return isActive;
    }

    public LocalDateTime getCreatedAt() {
        return createdAt;
    }

    public LocalDateTime getLastLoginAt() {
        return lastLoginAt;
    }

    private void setLastLoginAt(LocalDateTime time) {
        this.lastLoginAt = time;
    }

    /**
     * Records a login timestamp on the user entity.
     */
    public void recordLogin(LocalDateTime time) {
        setLastLoginAt(time != null ? time : LocalDateTime.now());
    }

    /**
     * Replaces the stored password hash with a new validated hash.
     */
    public void changePassword(String newHash) {
        setPasswordHash(newHash);
    }

    /**
     * Marks the user account as active.
     */
    public void activateAccount() {
        this.isActive = true;
    }

    /**
     * Marks the user account as inactive.
     */
    public void deactivateAccount() {
        this.isActive = false;
    }

    /**
     * Checks whether this user holds the specified role.
     */
    public boolean hasRole(UserRole role) {
        return role != null && this.role == role;
    }
}
