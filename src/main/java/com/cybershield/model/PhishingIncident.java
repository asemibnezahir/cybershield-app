package com.cybershield.model;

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

    private String getSenderEmail() {
        return senderEmail;
    }

    private String getSuspiciousUrl() {
        return suspiciousUrl;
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
