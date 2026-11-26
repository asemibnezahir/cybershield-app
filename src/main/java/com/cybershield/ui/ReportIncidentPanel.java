package com.cybershield.ui;

import com.cybershield.enums.IncidentStatus;
import com.cybershield.enums.Severity;
import com.cybershield.model.Incident;
import com.cybershield.model.MalwareIncident;
import com.cybershield.model.PhishingIncident;
import com.cybershield.model.UnauthorizedAccessIncident;
import com.cybershield.model.User;
import com.cybershield.service.IncidentService;
import java.awt.BorderLayout;
import java.awt.CardLayout;
import java.awt.FlowLayout;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;
import java.time.LocalDateTime;
import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JComboBox;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTextArea;
import javax.swing.JTextField;

/**
 * Swing panel for reporting Phishing, Malware, and Unauthorized Access incidents.
 */
public class ReportIncidentPanel extends JPanel {

    private final IncidentService incidentService;
    private final JTextField titleField;
    private final JTextArea descriptionArea;
    private final JTextField sourceField;
    private final JTextField assetField;

    private final User currentUser;
    private final Runnable onIncidentSubmitted;

    private JComboBox<String> incidentTypeCombo;
    private JPanel subtypeCardsPanel;
    private CardLayout subtypeCardLayout;

    // Phishing fields
    private JTextField senderEmailField;
    private JTextField suspiciousUrlField;
    private JTextField emailSubjectField;

    // Malware fields
    private JTextField malwareNameField;
    private JTextField malwareTypeField;
    private JTextField infectedFilePathField;

    // Unauthorized access fields
    private JTextField accessTypeField;
    private JTextField targetResourceField;
    private JTextField attemptedByField;

    private JLabel resultBannerLabel;
    private boolean dialogsEnabled = true;

    /**
     * Parameterless constructor preserving UML signature.
     */
    public ReportIncidentPanel() {
        this(new IncidentService(), null, null);
    }

    /**
     * Dependency-injection constructor wired from DashboardFrame.
     */
    public ReportIncidentPanel(IncidentService incidentService, User currentUser, Runnable onIncidentSubmitted) {
        if (incidentService == null) {
            throw new IllegalArgumentException("IncidentService cannot be null.");
        }
        this.incidentService = incidentService;
        this.currentUser = currentUser;
        this.onIncidentSubmitted = onIncidentSubmitted;

        this.titleField = new JTextField(28);
        this.descriptionArea = new JTextArea(4, 28);
        this.sourceField = new JTextField(28);
        this.assetField = new JTextField(28);
        initializeUI();
    }

    /**
     * Builds the incident reporting form with dynamic subtype-specific inputs.
     */
    public void initializeUI() {
        setLayout(new BorderLayout(0, 16));
        setBackground(ThemeManager.BACKGROUND);
        setBorder(BorderFactory.createEmptyBorder(18, 22, 18, 22));

        JPanel header = new JPanel(new BorderLayout(0, 4));
        header.setOpaque(false);
        JLabel title = new JLabel("Report Cyber Incident");
        ThemeManager.styleTitleLabel(title);
        JLabel subtitle = new JLabel(
                "Submit a phishing, malware, or unauthorized access event for automatic risk scoring");
        ThemeManager.styleSubtitleLabel(subtitle);
        header.add(title, BorderLayout.NORTH);
        header.add(subtitle, BorderLayout.SOUTH);
        add(header, BorderLayout.NORTH);

        JPanel formCard = ThemeManager.createGlassCard(ThemeManager.PRIMARY_GREEN, 14, new Insets(18, 22, 18, 22));
        formCard.setLayout(new GridBagLayout());
        GridBagConstraints gbc = new GridBagConstraints();
        gbc.insets = new Insets(6, 8, 6, 8);
        gbc.fill = GridBagConstraints.HORIZONTAL;
        gbc.anchor = GridBagConstraints.NORTHWEST;

        incidentTypeCombo = new JComboBox<>(new String[] { "PHISHING", "MALWARE", "UNAUTHORIZED_ACCESS" });
        ThemeManager.styleComboBox(incidentTypeCombo);
        incidentTypeCombo.addActionListener(e -> switchSubtypeCard());

        ThemeManager.styleTextField(titleField);
        ThemeManager.styleTextArea(descriptionArea);
        ThemeManager.styleTextField(sourceField);
        ThemeManager.styleTextField(assetField);

        ThemeManager.addFormRow(formCard, gbc, 0, "Incident Type:", incidentTypeCombo);
        ThemeManager.addFormRow(formCard, gbc, 1, "Incident Title *:", titleField);

        gbc.gridx = 0;
        gbc.gridy = 2;
        gbc.weightx = 0.35;
        formCard.add(ThemeManager.createFieldLabel("Description *:"), gbc);
        gbc.gridx = 1;
        gbc.weightx = 0.65;
        gbc.fill = GridBagConstraints.BOTH;
        gbc.weighty = 0.4;
        JScrollPane descScroll = ThemeManager.createDarkScrollPane(descriptionArea);
        formCard.add(descScroll, gbc);

        gbc.fill = GridBagConstraints.HORIZONTAL;
        gbc.weighty = 0.0;
        ThemeManager.addFormRow(formCard, gbc, 3, "Source Address (IP/Host):", sourceField);
        ThemeManager.addFormRow(formCard, gbc, 4, "Affected Asset:", assetField);

        // Subtype card container
        subtypeCardLayout = new CardLayout();
        subtypeCardsPanel = new JPanel(subtypeCardLayout);
        subtypeCardsPanel.setOpaque(false);
        subtypeCardsPanel.setBorder(BorderFactory.createTitledBorder(
                BorderFactory.createLineBorder(ThemeManager.BORDER),
                "Incident Type Details",
                0, 0, ThemeManager.FONT_BOLD, ThemeManager.PRIMARY_GREEN));

        subtypeCardsPanel.add(buildPhishingCard(), "PHISHING");
        subtypeCardsPanel.add(buildMalwareCard(), "MALWARE");
        subtypeCardsPanel.add(buildUnauthorizedAccessCard(), "UNAUTHORIZED_ACCESS");

        gbc.gridx = 0;
        gbc.gridy = 5;
        gbc.gridwidth = 2;
        gbc.weightx = 1.0;
        gbc.insets = new Insets(12, 6, 8, 6);
        formCard.add(subtypeCardsPanel, gbc);

        resultBannerLabel = new JLabel("Submit an incident to compute risk score and severity.");
        resultBannerLabel.setFont(ThemeManager.FONT_BOLD);
        resultBannerLabel.setForeground(ThemeManager.TEXT_SECONDARY);
        gbc.gridy = 6;
        gbc.insets = new Insets(6, 8, 4, 8);
        formCard.add(resultBannerLabel, gbc);

        JScrollPane formScroll = ThemeManager.createDarkScrollPane(formCard);
        formScroll.setBorder(BorderFactory.createEmptyBorder());
        formScroll.getViewport().setBackground(ThemeManager.BACKGROUND);
        add(formScroll, BorderLayout.CENTER);

        JPanel footer = new JPanel(new FlowLayout(FlowLayout.RIGHT, 10, 0));
        footer.setOpaque(false);
        JButton clearBtn = new JButton("Clear Form");
        ThemeManager.styleSecondaryButton(clearBtn);
        clearBtn.addActionListener(e -> clearFields());

        JButton submitBtn = new JButton("Submit Incident");
        ThemeManager.stylePrimaryButton(submitBtn);
        submitBtn.addActionListener(e -> submitIncident());

        footer.add(clearBtn);
        footer.add(submitBtn);
        add(footer, BorderLayout.SOUTH);
    }

    /**
     * Validates inputs, builds the concrete Incident subtype, and submits via IncidentService.
     */
    public void submitIncident() {
        if (!validateInput()) {
            return;
        }
        try {
            Incident incident = buildIncidentFromForm();
            boolean saved = (currentUser != null)
                    ? incidentService.reportIncident(currentUser, incident)
                    : incidentService.reportIncident(incident);

            if (saved) {
                Severity sev = incident.getSeverity();
                int score = incident.getRiskScore();
                resultBannerLabel.setForeground(ThemeManager.severityColor(sev));
                resultBannerLabel.setText(String.format(
                        "Submitted Incident #%d (%s) — Calculated Risk Score: %d/100 | Severity: %s",
                        incident.getIncidentId(), incident.getIncidentType(), score, sev));
                clearFieldsKeepBanner();
                if (onIncidentSubmitted != null) {
                    onIncidentSubmitted.run();
                }
                showMessage("Incident #" + incident.getIncidentId() + " submitted successfully.\n"
                        + "Risk Score: " + score + "/100 (" + sev + ")");
            } else {
                showMessage("Failed to save incident.");
            }
        } catch (RuntimeException ex) {
            resultBannerLabel.setForeground(ThemeManager.DANGER);
            resultBannerLabel.setText("Submission failed: " + ex.getMessage());
            if (dialogsEnabled) {
                JOptionPane.showMessageDialog(this, ex.getMessage(), "Submission Error", JOptionPane.ERROR_MESSAGE);
            }
        }
    }

    /**
     * Clears all form inputs and resets the result banner.
     */
    public void clearFields() {
        clearFieldsKeepBanner();
        resultBannerLabel.setForeground(ThemeManager.TEXT_SECONDARY);
        resultBannerLabel.setText("Submit an incident to compute risk score and severity.");
    }

    private void clearFieldsKeepBanner() {
        titleField.setText("");
        descriptionArea.setText("");
        sourceField.setText("");
        assetField.setText("");
        senderEmailField.setText("");
        suspiciousUrlField.setText("");
        emailSubjectField.setText("");
        malwareNameField.setText("");
        malwareTypeField.setText("");
        infectedFilePathField.setText("");
        accessTypeField.setText("");
        targetResourceField.setText("");
        attemptedByField.setText("");
    }

    private boolean validateInput() {
        if (titleField.getText() == null || titleField.getText().isBlank()) {
            showMessage("Incident title is required.");
            titleField.requestFocusInWindow();
            return false;
        }
        if (descriptionArea.getText() == null || descriptionArea.getText().isBlank()) {
            showMessage("Incident description is required.");
            descriptionArea.requestFocusInWindow();
            return false;
        }
        String type = (String) incidentTypeCombo.getSelectedItem();
        if ("PHISHING".equals(type)) {
            if (isBlank(senderEmailField.getText()) && isBlank(suspiciousUrlField.getText())) {
                showMessage("Provide at least Sender Email or Suspicious URL for a phishing incident.");
                return false;
            }
        } else if ("MALWARE".equals(type)) {
            if (isBlank(malwareNameField.getText()) || isBlank(malwareTypeField.getText())) {
                showMessage("Malware Name and Malware Type are required for a malware incident.");
                return false;
            }
        } else if ("UNAUTHORIZED_ACCESS".equals(type)) {
            if (isBlank(accessTypeField.getText()) || isBlank(targetResourceField.getText())) {
                showMessage("Access Type and Target Resource are required for an unauthorized access incident.");
                return false;
            }
        }
        return true;
    }

    private void showMessage(String message) {
        if (dialogsEnabled) {
            JOptionPane.showMessageDialog(this, message, "CyberShield Incident Report", JOptionPane.INFORMATION_MESSAGE);
        }
    }

    void setDialogsEnabled(boolean enabled) {
        this.dialogsEnabled = enabled;
    }

    private JPanel buildPhishingCard() {
        JPanel panel = new JPanel(new GridBagLayout());
        panel.setOpaque(false);
        GridBagConstraints gbc = createSubGridConstraints();

        senderEmailField = new JTextField(24);
        suspiciousUrlField = new JTextField(24);
        emailSubjectField = new JTextField(24);
        ThemeManager.styleTextField(senderEmailField);
        ThemeManager.styleTextField(suspiciousUrlField);
        ThemeManager.styleTextField(emailSubjectField);

        ThemeManager.addFormRow(panel, gbc, 0, "Sender Email:", senderEmailField);
        ThemeManager.addFormRow(panel, gbc, 1, "Suspicious URL:", suspiciousUrlField);
        ThemeManager.addFormRow(panel, gbc, 2, "Email Subject:", emailSubjectField);
        return panel;
    }

    private JPanel buildMalwareCard() {
        JPanel panel = new JPanel(new GridBagLayout());
        panel.setOpaque(false);
        GridBagConstraints gbc = createSubGridConstraints();

        malwareNameField = new JTextField(24);
        malwareTypeField = new JTextField(24);
        infectedFilePathField = new JTextField(24);
        ThemeManager.styleTextField(malwareNameField);
        ThemeManager.styleTextField(malwareTypeField);
        ThemeManager.styleTextField(infectedFilePathField);

        ThemeManager.addFormRow(panel, gbc, 0, "Malware Name *:", malwareNameField);
        ThemeManager.addFormRow(panel, gbc, 1, "Malware Type *:", malwareTypeField);
        ThemeManager.addFormRow(panel, gbc, 2, "Infected File Path:", infectedFilePathField);
        return panel;
    }

    private JPanel buildUnauthorizedAccessCard() {
        JPanel panel = new JPanel(new GridBagLayout());
        panel.setOpaque(false);
        GridBagConstraints gbc = createSubGridConstraints();

        accessTypeField = new JTextField(24);
        targetResourceField = new JTextField(24);
        attemptedByField = new JTextField(24);
        ThemeManager.styleTextField(accessTypeField);
        ThemeManager.styleTextField(targetResourceField);
        ThemeManager.styleTextField(attemptedByField);

        ThemeManager.addFormRow(panel, gbc, 0, "Access Type *:", accessTypeField);
        ThemeManager.addFormRow(panel, gbc, 1, "Target Resource *:", targetResourceField);
        ThemeManager.addFormRow(panel, gbc, 2, "Attempted By:", attemptedByField);
        return panel;
    }

    private static GridBagConstraints createSubGridConstraints() {
        GridBagConstraints gbc = new GridBagConstraints();
        gbc.insets = new Insets(5, 6, 5, 6);
        gbc.fill = GridBagConstraints.HORIZONTAL;
        return gbc;
    }

    private void switchSubtypeCard() {
        String selected = (String) incidentTypeCombo.getSelectedItem();
        if (selected != null) {
            subtypeCardLayout.show(subtypeCardsPanel, selected);
        }
    }

    private Incident buildIncidentFromForm() {
        String type = (String) incidentTypeCombo.getSelectedItem();
        String title = titleField.getText().trim();
        String desc = descriptionArea.getText().trim();
        String source = emptyToNull(sourceField.getText());
        String asset = emptyToNull(assetField.getText());
        LocalDateTime now = LocalDateTime.now();

        if ("PHISHING".equals(type)) {
            return new PhishingIncident(0, title, desc, IncidentStatus.OPEN, Severity.LOW, now,
                    source, asset, 0,
                    emptyToNull(senderEmailField.getText()),
                    emptyToNull(suspiciousUrlField.getText()),
                    emptyToNull(emailSubjectField.getText()));
        }
        if ("MALWARE".equals(type)) {
            return new MalwareIncident(0, title, desc, IncidentStatus.OPEN, Severity.LOW, now,
                    source, asset, 0,
                    emptyToNull(malwareNameField.getText()),
                    emptyToNull(malwareTypeField.getText()),
                    emptyToNull(infectedFilePathField.getText()));
        }
        return new UnauthorizedAccessIncident(0, title, desc, IncidentStatus.OPEN, Severity.LOW, now,
                source, asset, 0,
                emptyToNull(accessTypeField.getText()),
                emptyToNull(targetResourceField.getText()),
                emptyToNull(attemptedByField.getText()));
    }

    private static boolean isBlank(String text) {
        return text == null || text.isBlank();
    }

    private static String emptyToNull(String text) {
        return (text == null || text.isBlank()) ? null : text.trim();
    }

    // Package-private helpers for UI automated testing
    void selectIncidentType(String type) {
        incidentTypeCombo.setSelectedItem(type);
        switchSubtypeCard();
    }

    void setCommonFields(String title, String description, String source, String asset) {
        titleField.setText(title);
        descriptionArea.setText(description);
        sourceField.setText(source);
        assetField.setText(asset);
    }

    void setPhishingFields(String sender, String url, String subject) {
        senderEmailField.setText(sender);
        suspiciousUrlField.setText(url);
        emailSubjectField.setText(subject);
    }

    void setMalwareFields(String name, String type, String filePath) {
        malwareNameField.setText(name);
        malwareTypeField.setText(type);
        infectedFilePathField.setText(filePath);
    }

    void setUnauthorizedAccessFields(String accessType, String targetResource, String attemptedBy) {
        accessTypeField.setText(accessType);
        targetResourceField.setText(targetResource);
        attemptedByField.setText(attemptedBy);
    }

    String getResultBannerText() {
        return resultBannerLabel.getText();
    }
}
