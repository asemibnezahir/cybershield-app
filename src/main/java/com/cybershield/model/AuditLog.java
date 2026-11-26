package com.cybershield.model;

import java.time.LocalDateTime;

/**
 * Represents an immutable-style audit log record of a security or administrative action.
 */
public class AuditLog {

    private int logId;
    private int userId;
    private String action;
    private String details;
    private LocalDateTime timestamp;

    public AuditLog() {
        this.timestamp = LocalDateTime.now();
    }

    /**
     * Controlled hydration constructor for DAO ResultSet mapping and audit log creation.
     */
    public AuditLog(int logId, int userId, String action, String details, LocalDateTime timestamp) {
        if (logId < 0) {
            throw new IllegalArgumentException("Log ID cannot be negative.");
        }
        if (action == null || action.isBlank()) {
            throw new IllegalArgumentException("Audit action cannot be null or blank.");
        }
        this.logId = logId;
        this.userId = Math.max(userId, 0);
        this.action = action.trim();
        this.details = (details != null) ? details.trim() : null;
        this.timestamp = (timestamp != null) ? timestamp : LocalDateTime.now();
    }

    public int getLogId() {
        return logId;
    }

    /**
     * Assigns the database-generated ID once to an unpersisted audit log instance.
     */
    public void assignGeneratedId(int logId) {
        if (logId <= 0) {
            throw new IllegalArgumentException("Generated log ID must be positive.");
        }
        if (this.logId != 0 && this.logId != logId) {
            throw new IllegalStateException("Audit log ID is already assigned.");
        }
        this.logId = logId;
    }

    public int getUserId() {
        return userId;
    }

    public String getAction() {
        return action;
    }

    public String getDetails() {
        return details;
    }

    public LocalDateTime getTimestamp() {
        return timestamp;
    }

    /**
     * Validates that audit metadata is ready to be persisted by AuditService.
     */
    public void recordAction() {
        if (action == null || action.isBlank()) {
            throw new IllegalStateException("Audit action must be set before recording.");
        }
        if (timestamp == null) {
            this.timestamp = LocalDateTime.now();
        }
    }
}
