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
     * Protected constructor for full subclass initialization while keeping fields private.
     */
    protected User(int personId, String fullName, String email, String contactNumber,
                   String username, String passwordHash, UserRole role) {
        super(personId, fullName, email, contactNumber);
        setUsername(username);
        setPasswordHash(passwordHash);
        setRole(role);
        this.isActive = true;
        this.createdAt = LocalDateTime.now();
    }

    private String getUsername() {
        return username;
    }

    private void setUsername(String username) {
        if (username == null || username.isBlank()) {
            throw new IllegalArgumentException("Username cannot be null or blank.");
        }
        this.username = username.trim();
    }

    private String getPasswordHash() {
        return passwordHash;
    }

    private void setPasswordHash(String hash) {
        if (hash == null || hash.isBlank()) {
            throw new IllegalArgumentException("Password hash cannot be null or blank.");
        }
        this.passwordHash = hash;
    }

    private UserRole getRole() {
        return role;
    }

    private void setRole(UserRole role) {
        if (role == null) {
            throw new IllegalArgumentException("User role cannot be null.");
        }
        this.role = role;
    }

    private boolean isActive() {
        return isActive;
    }

    private LocalDateTime getCreatedAt() {
        return createdAt;
    }

    private LocalDateTime getLastLoginAt() {
        return lastLoginAt;
    }

    private void setLastLoginAt(LocalDateTime time) {
        this.lastLoginAt = time;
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
