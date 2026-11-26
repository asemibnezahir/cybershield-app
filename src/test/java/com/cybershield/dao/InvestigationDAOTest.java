package com.cybershield.dao;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.cybershield.enums.IncidentStatus;
import com.cybershield.enums.Severity;
import com.cybershield.model.Investigation;
import com.cybershield.model.PhishingIncident;
import com.cybershield.model.SecurityAnalyst;
import com.cybershield.security.PasswordHasher;
import java.nio.file.Path;
import java.time.LocalDateTime;
import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class InvestigationDAOTest {

    private DatabaseConnection dbConnection;
    private UserDAO userDAO;
    private IncidentDAO incidentDAO;
    private InvestigationDAO investigationDAO;
    private int analystId;
    private int incidentId;

    @BeforeEach
    void setUp(@TempDir Path tempDir) {
        System.setProperty("cybershield.db.url", "jdbc:sqlite:" + tempDir.resolve("investigations_test.db").toAbsolutePath());
        dbConnection = new DatabaseConnection();
        userDAO = new UserDAO(dbConnection.getConnection());
        incidentDAO = new IncidentDAO(dbConnection.getConnection());
        investigationDAO = new InvestigationDAO(dbConnection.getConnection());

        PasswordHasher hasher = new PasswordHasher();
        SecurityAnalyst analyst = new SecurityAnalyst(0, "Analyst One", "analyst1@cybershield.local", "555-2222",
                "analyst1", hasher.hashPassword("Analyst!123"), 2001, "SOC");
        userDAO.saveUser(analyst);
        analystId = analyst.getPersonId();

        PhishingIncident incident = new PhishingIncident(0, "Phish Case", "Suspicious email",
                IncidentStatus.OPEN, Severity.HIGH, LocalDateTime.now(),
                "198.51.100.5", "Inbox-9", 70, "bad@evil.test", "https://evil.test", "Verify Account");
        incidentDAO.saveIncident(incident);
        incidentId = incident.getIncidentId();
    }

    @AfterEach
    void tearDown() {
        if (dbConnection != null) {
            dbConnection.closeConnection();
        }
        System.clearProperty("cybershield.db.url");
    }

    @Test
    void saveFindUpdateAndCascadeBehavior() {
        Investigation inv = new Investigation(0, incidentId, analystId,
                "Initial triage", "Checked mail headers", LocalDateTime.now(), null);
        assertTrue(investigationDAO.saveInvestigation(inv));
        assertTrue(inv.getInvestigationId() > 0);

        Investigation byId = investigationDAO.findInvestigationById(inv.getInvestigationId());
        assertNotNull(byId);
        assertEquals(incidentId, byId.getIncidentId());
        assertEquals(analystId, byId.getAnalystId());
        assertNull(byId.getCompletedAt());

        Investigation byIncident = investigationDAO.findByIncidentId(incidentId);
        assertNotNull(byIncident);
        assertEquals(inv.getInvestigationId(), byIncident.getInvestigationId());

        byId.updateFindings("Confirmed spoofed SPF/DKIM");
        byId.addNote("Blocked sender domain");
        byId.completeInvestigation(analystId);
        assertTrue(investigationDAO.updateInvestigation(byId));

        Investigation reloaded = investigationDAO.findInvestigationById(inv.getInvestigationId());
        assertEquals("Confirmed spoofed SPF/DKIM", reloaded.getFindings());
        assertTrue(reloaded.getNotes().contains("Blocked sender domain"));
        assertNotNull(reloaded.getCompletedAt());
        assertEquals(Integer.valueOf(analystId), reloaded.getCompletedByUserId());

        List<Investigation> all = investigationDAO.findAllInvestigations();
        assertEquals(1, all.size());
        assertEquals(1, investigationDAO.findCompletedInvestigations().size());

        // Analyst cannot be deleted while referenced by an investigation (ON DELETE RESTRICT)
        assertThrows(IllegalStateException.class, () -> userDAO.deleteUser(analystId));

        // Deleting incident cascades to investigation (ON DELETE CASCADE)
        assertTrue(incidentDAO.deleteIncident(incidentId));
        assertNull(investigationDAO.findInvestigationById(inv.getInvestigationId()));
    }

    @Test
    void enforcesForeignKeysAndRejectsInvalidInputs() {
        Investigation badIncident = new Investigation(0, 99999, analystId, "", "", LocalDateTime.now(), null);
        assertThrows(IllegalStateException.class, () -> investigationDAO.saveInvestigation(badIncident));

        Investigation badAnalyst = new Investigation(0, incidentId, 99999, "", "", LocalDateTime.now(), null);
        assertThrows(IllegalStateException.class, () -> investigationDAO.saveInvestigation(badAnalyst));

        assertThrows(IllegalArgumentException.class, () -> investigationDAO.saveInvestigation(null));
        assertThrows(IllegalArgumentException.class, () -> investigationDAO.findInvestigationById(0));
        assertThrows(IllegalArgumentException.class, () -> investigationDAO.findByIncidentId(-1));
    }
}
