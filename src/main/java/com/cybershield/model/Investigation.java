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

    private String getFindings() {
        return findings;
    }

    private String getNotes() {
        return notes;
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
