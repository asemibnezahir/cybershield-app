package com.cybershield.dao;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.cybershield.enums.IncidentStatus;
import com.cybershield.enums.Severity;
import com.cybershield.model.Incident;
import com.cybershield.model.MalwareIncident;
import com.cybershield.model.PhishingIncident;
import com.cybershield.model.Reporter;
import com.cybershield.model.UnauthorizedAccessIncident;
import com.cybershield.security.PasswordHasher;
import java.nio.file.Path;
import java.time.LocalDateTime;
import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class IncidentDAOTest {

    private DatabaseConnection dbConnection;
    private UserDAO userDAO;
    private IncidentDAO incidentDAO;
    private int reporterId;

    @BeforeEach
    void setUp(@TempDir Path tempDir) {
        System.setProperty("cybershield.db.url", "jdbc:sqlite:" + tempDir.resolve("incidents_test.db").toAbsolutePath());
        dbConnection = new DatabaseConnection();
        userDAO = new UserDAO(dbConnection.getConnection());
        incidentDAO = new IncidentDAO(dbConnection.getConnection());

        PasswordHasher hasher = new PasswordHasher();
        Reporter reporter = new Reporter(0, "Rep One", "rep1@cybershield.local", "555-1111",
                "rep1", hasher.hashPassword("Secret!123"), true, LocalDateTime.now(), null, "Finance");
        userDAO.saveUser(reporter);
        reporterId = reporter.getPersonId();
    }

    @AfterEach
    void tearDown() {
        if (dbConnection != null) {
            dbConnection.closeConnection();
        }
        System.clearProperty("cybershield.db.url");
    }

    @Test
    void saveFindFilterUpdateDeleteAllIncidentSubtypesAndOwnership() {
        PhishingIncident phishing = new PhishingIncident(0, "Fake HR Email", "Credential harvesting link",
                IncidentStatus.OPEN, Severity.HIGH, LocalDateTime.now().minusHours(2),
                "198.51.100.10", "Mail Gateway", 65,
                "spoof@bad.example", "https://bad.example/login", "Urgent Password Expiry");
        MalwareIncident malware = new MalwareIncident(0, "Workstation Ransomware", "Suspicious binary execution",
                IncidentStatus.IN_PROGRESS, Severity.CRITICAL, LocalDateTime.now().minusHours(1),
                "10.0.0.45", "FIN-WS-09", 92,
                "LockCrypt", "Ransomware", "C:\\temp\\dropper.exe");
        UnauthorizedAccessIncident unauth = new UnauthorizedAccessIncident(0, "SSH Brute Force", "Repeated failed logins",
                IncidentStatus.OPEN, Severity.MEDIUM, LocalDateTime.now(),
                "203.0.113.77", "JumpHost-01", 40,
                "SSH", "/etc/ssh/sshd_config", "unknown_bot");

        assertTrue(incidentDAO.saveIncident(phishing, reporterId));
        assertTrue(incidentDAO.saveIncident(malware, reporterId));
        assertTrue(incidentDAO.saveIncident(unauth));

        assertTrue(phishing.getIncidentId() > 0);
        assertTrue(malware.getIncidentId() > 0);
        assertTrue(unauth.getIncidentId() > 0);

        Incident loadedPhishing = incidentDAO.findIncidentById(phishing.getIncidentId());
        PhishingIncident p = assertInstanceOf(PhishingIncident.class, loadedPhishing);
        assertEquals("spoof@bad.example", p.getSenderEmail());
        assertEquals("https://bad.example/login", p.getSuspiciousUrl());
        assertEquals("Urgent Password Expiry", p.getEmailSubject());

        Incident loadedMalware = incidentDAO.findIncidentById(malware.getIncidentId());
        MalwareIncident m = assertInstanceOf(MalwareIncident.class, loadedMalware);
        assertEquals("LockCrypt", m.getMalwareName());
        assertEquals("C:\\temp\\dropper.exe", m.getInfectedFilePath());

        Incident loadedUnauth = incidentDAO.findIncidentById(unauth.getIncidentId());
        UnauthorizedAccessIncident u = assertInstanceOf(UnauthorizedAccessIncident.class, loadedUnauth);
        assertEquals("SSH", u.getAccessType());
        assertEquals("unknown_bot", u.getAttemptedBy());

        assertEquals(3, incidentDAO.findAllIncidents().size());
        assertEquals(2, incidentDAO.findByReporterId(reporterId).size());
        assertEquals(1, incidentDAO.findBySeverity(Severity.CRITICAL).size());
        assertEquals(2, incidentDAO.findByStatus(IncidentStatus.OPEN).size());
        assertEquals(1, incidentDAO.findByTitleContaining("ransom").size());
        assertEquals(1, incidentDAO.findByTitleContaining("FAKE HR EMAIL").size());
        assertEquals(1, incidentDAO.findByTitleContainingAndReporterId("hr", reporterId).size());
        assertEquals(0, incidentDAO.findByTitleContainingAndReporterId("hr", reporterId + 999).size());
        assertNull(incidentDAO.findIncidentById(99999));

        // Update phishing details, risk score, severity, and status
        p.updtPDtls("https://updated.example", "Updated Subject");
        p.updateRiskScore(82);
        p.updateSeverity(Severity.CRITICAL);
        p.updateStatus(IncidentStatus.RESOLVED);
        assertTrue(incidentDAO.updateIncident(p));

        PhishingIncident updatedP = (PhishingIncident) incidentDAO.findIncidentById(p.getIncidentId());
        assertEquals(82, updatedP.getRiskScore());
        assertEquals(Severity.CRITICAL, updatedP.getSeverity());
        assertEquals(IncidentStatus.RESOLVED, updatedP.getStatus());
        assertEquals("https://updated.example", updatedP.getSuspiciousUrl());

        assertTrue(incidentDAO.deleteIncident(unauth.getIncidentId()));
        assertNull(incidentDAO.findIncidentById(unauth.getIncidentId()));
        assertFalse(incidentDAO.deleteIncident(99999));
    }

    @Test
    void enforcesForeignKeyAndPersistenceAcrossRestart() {
        PhishingIncident invalidOwner = new PhishingIncident(0, "Bad FK", "Invalid reporter",
                IncidentStatus.OPEN, Severity.LOW, LocalDateTime.now(),
                "192.0.2.1", "Asset-1", 10, "a@b.com", "https://b.com", "Subj");
        assertThrows(IllegalStateException.class, () -> incidentDAO.saveIncident(invalidOwner, 99999));

        MalwareIncident valid = new MalwareIncident(0, "Trojan Alert", "Trojan found",
                IncidentStatus.OPEN, Severity.HIGH, LocalDateTime.now(),
                "10.1.2.3", "SRV-02", 60, "AgentTesla", "Trojan", "/var/tmp/a.bin");
        assertTrue(incidentDAO.saveIncident(valid, reporterId));

        dbConnection.closeConnection();
        incidentDAO = new IncidentDAO(dbConnection.getConnection());
        Incident reloaded = incidentDAO.findIncidentById(valid.getIncidentId());
        assertNotNull(reloaded);
        assertEquals("Trojan Alert", reloaded.getTitle());

        assertThrows(IllegalArgumentException.class, () -> incidentDAO.saveIncident(null));
        assertThrows(IllegalArgumentException.class, () -> incidentDAO.findIncidentById(0));
        assertThrows(IllegalArgumentException.class, () -> incidentDAO.findBySeverity(null));
        assertThrows(IllegalArgumentException.class, () -> incidentDAO.findByStatus(null));
        assertThrows(IllegalArgumentException.class, () -> incidentDAO.findByReporterId(-5));
    }
}
