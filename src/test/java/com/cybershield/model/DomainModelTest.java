package com.cybershield.model;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.cybershield.enums.IncidentStatus;
import com.cybershield.enums.Severity;
import java.time.LocalDateTime;
import java.util.List;
import org.junit.jupiter.api.Test;

class DomainModelTest {

    @Test
    void reporterDomainMethodsWorkInMemoryWithoutDatabase() {
        Reporter reporter = new Reporter(10, "Bob Rep", "bob@org.local", "555-1000",
                "bob", "hash", true, LocalDateTime.now(), null, "OrgA");
        PhishingIncident p = new PhishingIncident(1, "Phish", "Bad link",
                IncidentStatus.OPEN, Severity.MEDIUM, LocalDateTime.now(),
                "198.51.100.2", "Mail", 35, "bad@evil.test", "http://evil.test", "Reset");

        reporter.submitIncident(p);
        List<Incident> own = reporter.viewOwnIncidents();
        assertEquals(1, own.size());
        assertEquals("Phish", own.get(0).getTitle());
        assertThrows(UnsupportedOperationException.class, () -> own.add(p));

        reporter.deactivateAccount();
        assertThrows(SecurityException.class, () -> reporter.submitIncident(p));
    }

    @Test
    void adminDomainMethodsValidateAuthorityAndRecordSessionAuditLogs() {
        Admin admin = new Admin(1, "Root Admin", "root@cybershield.local", "555-0001",
                "root", "hash", true, LocalDateTime.now(), null, 1, "SecOps");

        admin.manageUsers();
        admin.manageSystemSettings();
        List<AuditLog> logs = admin.viewAuditLogs();
        assertEquals(2, logs.size());
        assertEquals("ADMIN_MANAGE_USERS", logs.get(0).getAction());
        assertEquals("ADMIN_MANAGE_SETTINGS", logs.get(1).getAction());
        assertFalse(admin.getSystemSettingsSnapshot().isEmpty());

        admin.deactivateAccount();
        assertThrows(SecurityException.class, admin::manageUsers);
        assertThrows(SecurityException.class, admin::manageSystemSettings);
        assertThrows(SecurityException.class, admin::viewAuditLogs);
    }

    @Test
    void securityAnalystDomainMethodsAnalyzeUpdateAndGenerateReport() {
        SecurityAnalyst analyst = new SecurityAnalyst(2, "Alice SOC", "alice@cybershield.local", "555-0002",
                "alice", "hash", 2, "SOC");
        MalwareIncident m = new MalwareIncident(5, "Ransomware Detected", "Encrypted files",
                IncidentStatus.OPEN, Severity.CRITICAL, LocalDateTime.now(),
                "10.0.0.15", "FIN-DB-01", 85, "CryptX", "Ransomware", "C:\\bad.exe");

        analyst.analyzeIncident(m);
        assertEquals(IncidentStatus.IN_PROGRESS, m.getStatus());

        analyst.updateIncidentStatus(5, IncidentStatus.RESOLVED);
        assertEquals(IncidentStatus.RESOLVED, m.getStatus());

        String report = analyst.genAnalysisReport(5);
        assertTrue(report.contains("Ransomware Detected"));
        assertTrue(report.contains("85/100"));
        assertTrue(report.contains("Alice SOC"));

        assertThrows(IllegalArgumentException.class, () -> analyst.updateIncidentStatus(999, IncidentStatus.CLOSED));
        assertThrows(IllegalArgumentException.class, () -> analyst.genAnalysisReport(999));
    }
}
