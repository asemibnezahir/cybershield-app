package com.cybershield.model;

import java.time.LocalDateTime;

/**
 * Represents a security investigation linked to a cyber incident and assigned analyst.
 */
public class Investigation {

    private int investigationId;
    private int incidentId;
    private int analystId;
    private String findings;
    private String notes;
    private LocalDateTime startedAt;
    private LocalDateTime completedAt;

    public Investigation() {
        this.startedAt = LocalDateTime.now();
        this.findings = "";
        this.notes = "";
    }

    /**
     * Controlled hydration constructor for DAO ResultSet mapping and investigation creation.
     */
    public Investigation(int investigationId, int incidentId, int analystId,
                         String findings, String notes,
                         LocalDateTime startedAt, LocalDateTime completedAt) {
        if (investigationId < 0) {
            throw new IllegalArgumentException("Investigation ID cannot be negative.");
        }
        if (incidentId <= 0) {
            throw new IllegalArgumentException("Incident ID must be positive.");
        }
        if (analystId <= 0) {
            throw new IllegalArgumentException("Analyst ID must be positive.");
        }
        this.investigationId = investigationId;
        this.incidentId = incidentId;
        this.analystId = analystId;
        this.findings = (findings != null) ? findings : "";
        this.notes = (notes != null) ? notes : "";
        this.startedAt = (startedAt != null) ? startedAt : LocalDateTime.now();
        this.completedAt = completedAt;
    }

    public int getInvestigationId() {
        return investigationId;
    }

    /**
     * Assigns the database-generated ID once to an unpersisted investigation instance.
     */
    public void assignGeneratedId(int investigationId) {
        if (investigationId <= 0) {
            throw new IllegalArgumentException("Generated investigation ID must be positive.");
        }
        if (this.investigationId != 0 && this.investigationId != investigationId) {
            throw new IllegalStateException("Investigation ID is already assigned.");
        }
        this.investigationId = investigationId;
    }

    public int getIncidentId() {
        return incidentId;
    }

    public int getAnalystId() {
        return analystId;
    }

    public String getFindings() {
        return findings;
    }

    public String getNotes() {
        return notes;
    }

    public LocalDateTime getStartedAt() {
        return startedAt;
    }

    public LocalDateTime getCompletedAt() {
        return completedAt;
    }

    /**
     * Replaces or updates investigation findings when the investigation is still open.
     */
    public void updateFindings(String findings) {
        if (completedAt != null) {
            throw new IllegalStateException("Cannot update findings of a completed investigation.");
        }
        if (findings == null || findings.isBlank()) {
            throw new IllegalArgumentException("Findings cannot be null or blank.");
        }
        this.findings = findings.trim();
    }

    /**
     * Appends an investigation note when the investigation is still open.
     */
    public void addNote(String note) {
        if (completedAt != null) {
            throw new IllegalStateException("Cannot add notes to a completed investigation.");
        }
        if (note == null || note.isBlank()) {
            throw new IllegalArgumentException("Note cannot be null or blank.");
        }
        String trimmed = note.trim();
        if (this.notes == null || this.notes.isBlank()) {
            this.notes = trimmed;
        } else {
            this.notes = this.notes + System.lineSeparator() + trimmed;
        }
    }

    /**
     * Marks the investigation as completed with the current timestamp.
     */
    public void completeInvestigation() {
        if (this.completedAt != null) {
            throw new IllegalStateException("Investigation is already completed.");
        }
        this.completedAt = LocalDateTime.now();
    }
}
