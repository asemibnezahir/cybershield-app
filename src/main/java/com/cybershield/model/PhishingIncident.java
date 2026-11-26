package com.cybershield.model;

import com.cybershield.enums.IncidentStatus;
import com.cybershield.enums.Severity;
import java.time.LocalDateTime;

/**
 * Represents a phishing cybersecurity incident.
 */
public class PhishingIncident extends Incident {

    private String senderEmail;
    private String suspiciousUrl;
    private String emailSubject;

    public PhishingIncident() {
        super();
    }

    /**
     * Controlled hydration constructor for DAO ResultSet mapping and incident creation.
     */
    public PhishingIncident(int incidentId, String title, String description,
                            IncidentStatus status, Severity severity, LocalDateTime reportedAt,
                            String sourceAddress, String affectedAsset, int riskScore,
                            String senderEmail, String suspiciousUrl, String emailSubject) {
        super(incidentId, title, description, status, severity, reportedAt,
                sourceAddress, affectedAsset, riskScore);
        this.senderEmail = (senderEmail != null) ? senderEmail.trim() : null;
        this.suspiciousUrl = (suspiciousUrl != null) ? suspiciousUrl.trim() : null;
        this.emailSubject = (emailSubject != null) ? emailSubject.trim() : null;
    }

    public String getSenderEmail() {
        return senderEmail;
    }

    public String getSuspiciousUrl() {
        return suspiciousUrl;
    }

    public String getEmailSubject() {
        return emailSubject;
    }

    /**
     * Updates phishing-specific URL and email subject details.
     */
    public void updtPDtls(String url, String subject) {
        if (url == null || url.isBlank()) {
            throw new IllegalArgumentException("Suspicious URL cannot be null or blank.");
        }
        if (subject == null || subject.isBlank()) {
            throw new IllegalArgumentException("Email subject cannot be null or blank.");
        }
        this.suspiciousUrl = url.trim();
        this.emailSubject = subject.trim();
    }

    @Override
    public String getIncidentType() {
        return "PHISHING";
    }
}
