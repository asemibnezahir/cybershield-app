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

    private String getAction() {
        return action;
    }

    private LocalDateTime getTimestamp() {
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
