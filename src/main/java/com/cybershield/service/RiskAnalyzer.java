package com.cybershield.service;

import com.cybershield.enums.Severity;
import com.cybershield.model.Incident;
import com.cybershield.model.MalwareIncident;
import com.cybershield.model.PhishingIncident;
import com.cybershield.model.UnauthorizedAccessIncident;
import java.util.Locale;

/**
 * Evaluates cyber incidents to compute a 0-100 risk score and derive Severity.
 */
public class RiskAnalyzer {

    private static final int MEDIUM_THRESHOLD = 25;

    private final int HIGH_THRESHOLD;
    private final int CRITICAL_THRESHOLD;

    public RiskAnalyzer() {
        this.HIGH_THRESHOLD = 50;
        this.CRITICAL_THRESHOLD = 75;
    }

    /**
     * Calculates an aggregate risk score clamped to [0, 100].
     */
    public int calculateRiskScore(Incident incident) {
        if (incident == null) {
            throw new IllegalArgumentException("Incident cannot be null for risk calculation.");
        }
        int total = analyzeThreatType(incident)
                + analyzeImpact(incident)
                + analyzeIndicators(incident);
        return Math.max(0, Math.min(100, total));
    }

    /**
     * Maps a 0-100 risk score to Severity thresholds:
     * LOW (0-24), MEDIUM (25-49), HIGH (50-74), CRITICAL (75-100).
     */
    public Severity determineSeverity(int score) {
        if (score < 0 || score > 100) {
            throw new IllegalArgumentException("Risk score must be between 0 and 100.");
        }
        if (score >= CRITICAL_THRESHOLD) {
            return Severity.CRITICAL;
        }
        if (score >= HIGH_THRESHOLD) {
            return Severity.HIGH;
        }
        if (score >= MEDIUM_THRESHOLD) {
            return Severity.MEDIUM;
        }
        return Severity.LOW;
    }

    private int analyzeThreatType(Incident incident) {
        if (incident instanceof MalwareIncident malware) {
            int score = 25;
            String type = normalize(malware.getMalwareType());
            if (containsAny(type, "ransomware", "rootkit", "worm", "trojan", "wiper")) {
                score += 15;
            } else if (!type.isEmpty()) {
                score += 5;
            }
            return score;
        }
        if (incident instanceof UnauthorizedAccessIncident unauth) {
            int score = 20;
            String access = normalize(unauth.getAccessType());
            if (containsAny(access, "root", "admin", "privilege", "ssh", "rdp", "database", "vpn")) {
                score += 15;
            } else if (!access.isEmpty()) {
                score += 5;
            }
            return score;
        }
        if (incident instanceof PhishingIncident phishing) {
            int score = 10;
            String url = normalize(phishing.getSuspiciousUrl());
            if (containsAny(url, "http://", "login", "verify", "reset", "token", "account")) {
                score += 10;
            } else if (!url.isEmpty()) {
                score += 5;
            }
            return score;
        }
        return 10;
    }

    private int analyzeImpact(Incident incident) {
        int score = 0;
        String asset = normalize(incident.getAffectedAsset());
        String description = normalize(incident.getDescription());

        if (!asset.isEmpty()) {
            score += 3;
            if (containsAny(asset, "database", "db", "domain", "controller", "prod", "server",
                    "gateway", "finance", "payroll", "auth", "firewall")) {
                score += 17;
            }
        }
        if (containsAny(description, "outage", "encrypt", "exfiltrat", "compromis", "production",
                "data leak", "credentials", "privilege escalation")) {
            score += 15;
        }
        return Math.min(35, score);
    }

    private int analyzeIndicators(Incident incident) {
        int score = 0;
        String source = normalize(incident.getSourceAddress());
        String title = normalize(incident.getTitle());

        if (!source.isEmpty()) {
            score += 2;
            if (!source.startsWith("127.") && !source.equals("localhost")) {
                score += 5;
            }
        }

        if (containsAny(title, "critical", "urgent", "ransom", "breach", "brute", "exploit")) {
            score += 10;
        }

        if (incident instanceof MalwareIncident malware && !normalize(malware.getInfectedFilePath()).isEmpty()) {
            score += 5;
        } else if (incident instanceof PhishingIncident phishing && !normalize(phishing.getSenderEmail()).isEmpty()) {
            score += 5;
        } else if (incident instanceof UnauthorizedAccessIncident unauth
                && !normalize(unauth.getAttemptedBy()).isEmpty()) {
            score += 5;
        }

        return Math.min(25, score);
    }

    private static String normalize(String value) {
        return value == null ? "" : value.trim().toLowerCase(Locale.ROOT);
    }

    private static boolean containsAny(String haystack, String... needles) {
        for (String needle : needles) {
            if (haystack.contains(needle)) {
                return true;
            }
        }
        return false;
    }
}
