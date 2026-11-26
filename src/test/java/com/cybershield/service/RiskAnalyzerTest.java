package com.cybershield.service;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.cybershield.enums.IncidentStatus;
import com.cybershield.enums.Severity;
import com.cybershield.model.MalwareIncident;
import com.cybershield.model.PhishingIncident;
import com.cybershield.model.UnauthorizedAccessIncident;
import java.time.LocalDateTime;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class RiskAnalyzerTest {

    private RiskAnalyzer riskAnalyzer;

    @BeforeEach
    void setUp() {
        riskAnalyzer = new RiskAnalyzer();
    }

    @Test
    void determinesSeverityAcrossAllFourThresholdBands() {
        assertEquals(Severity.LOW, riskAnalyzer.determineSeverity(0));
        assertEquals(Severity.LOW, riskAnalyzer.determineSeverity(24));
        assertEquals(Severity.MEDIUM, riskAnalyzer.determineSeverity(25));
        assertEquals(Severity.MEDIUM, riskAnalyzer.determineSeverity(49));
        assertEquals(Severity.HIGH, riskAnalyzer.determineSeverity(50));
        assertEquals(Severity.HIGH, riskAnalyzer.determineSeverity(74));
        assertEquals(Severity.CRITICAL, riskAnalyzer.determineSeverity(75));
        assertEquals(Severity.CRITICAL, riskAnalyzer.determineSeverity(100));

        assertThrows(IllegalArgumentException.class, () -> riskAnalyzer.determineSeverity(-1));
        assertThrows(IllegalArgumentException.class, () -> riskAnalyzer.determineSeverity(101));
    }

    @Test
    void calculatesRiskScoresInValidRangeForIncidentSubtypes() {
        PhishingIncident lowPhishing = new PhishingIncident(0, "Newsletter Suspicion", "Minor spam",
                IncidentStatus.OPEN, Severity.LOW, LocalDateTime.now(),
                "127.0.0.1", "Desktop", 0, "", "", "Promo");
        int lowScore = riskAnalyzer.calculateRiskScore(lowPhishing);
        assertTrue(lowScore >= 0 && lowScore <= 24);
        assertEquals(Severity.LOW, riskAnalyzer.determineSeverity(lowScore));

        MalwareIncident criticalMalware = new MalwareIncident(0, "Critical Ransomware Breach",
                "Production database encrypted and data exfiltration detected",
                IncidentStatus.OPEN, Severity.LOW, LocalDateTime.now(),
                "198.51.100.99", "Production Finance Database Server", 0,
                "LockBit", "Ransomware", "C:\\Windows\\Temp\\payload.exe");
        int criticalScore = riskAnalyzer.calculateRiskScore(criticalMalware);
        assertTrue(criticalScore >= 75 && criticalScore <= 100);
        assertEquals(Severity.CRITICAL, riskAnalyzer.determineSeverity(criticalScore));

        UnauthorizedAccessIncident unauth = new UnauthorizedAccessIncident(0, "Brute Force Attempt",
                "Failed SSH attempts", IncidentStatus.OPEN, Severity.LOW, LocalDateTime.now(),
                "203.0.113.45", "Auth Gateway", 0, "SSH Root", "/etc/shadow", "bot");
        int unauthScore = riskAnalyzer.calculateRiskScore(unauth);
        assertTrue(unauthScore >= 50 && unauthScore <= 100);
        assertTrue(riskAnalyzer.determineSeverity(unauthScore) == Severity.HIGH
                || riskAnalyzer.determineSeverity(unauthScore) == Severity.CRITICAL);

        assertThrows(IllegalArgumentException.class, () -> riskAnalyzer.calculateRiskScore(null));
    }
}
