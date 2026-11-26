package com.cybershield.ui;

import com.cybershield.enums.IncidentStatus;
import com.cybershield.enums.Severity;
import com.cybershield.enums.UserRole;
import com.cybershield.model.Incident;
import com.cybershield.model.MalwareIncident;
import com.cybershield.model.PhishingIncident;
import com.cybershield.model.UnauthorizedAccessIncident;
import com.cybershield.model.User;
import com.cybershield.service.IncidentService;
import java.awt.BorderLayout;
import java.awt.Component;
import java.awt.FlowLayout;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.List;
import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JComboBox;
import javax.swing.JDialog;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTable;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.ListSelectionModel;
import javax.swing.SwingUtilities;
import javax.swing.table.DefaultTableCellRenderer;
import javax.swing.table.DefaultTableModel;

/**
 * Swing panel for browsing, searching, filtering, viewing, and updating cyber incidents.
 */
public class IncidentManagementPanel extends JPanel {

    private static final DateTimeFormatter TIME_FMT = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm");

    private final IncidentService incidentService;
    private final JTable incidentTable;
    private final JTextField searchField;

    private final User currentUser;
    private final Runnable onDataChanged;

    private DefaultTableModel tableModel;
    private JComboBox<String> severityFilterCombo;
    private JComboBox<String> statusFilterCombo;
    private JButton updateButton;
    private List<Incident> displayedIncidents = new ArrayList<>();
    private boolean updatingFilters;

    /**
     * Parameterless constructor preserving UML signature.
     */
    public IncidentManagementPanel() {
        this(new IncidentService(), null, null);
    }

    /**
     * Dependency-injection constructor wired from DashboardFrame.
     */
    public IncidentManagementPanel(IncidentService incidentService, User currentUser, Runnable onDataChanged) {
        if (incidentService == null) {
            throw new IllegalArgumentException("IncidentService cannot be null.");
        }
        this.incidentService = incidentService;
        this.currentUser = currentUser;
        this.onDataChanged = onDataChanged;
        this.incidentTable = new JTable();
        this.searchField = new JTextField(18);
        initializeUI();
    }

    /**
     * Builds the incident table, filter bar, and action controls.
     */
    public void initializeUI() {
        setLayout(new BorderLayout(0, 14));
        setBackground(LoginFrame.BG_PRIMARY);
        setBorder(BorderFactory.createEmptyBorder(18, 22, 18, 22));

        JPanel topPanel = new JPanel(new BorderLayout(0, 10));
        topPanel.setOpaque(false);

        JLabel title = new JLabel("Incident Management");
        title.setFont(LoginFrame.FONT_TITLE);
        title.setForeground(LoginFrame.TEXT_PRIMARY);
        topPanel.add(title, BorderLayout.NORTH);

        JPanel toolbar = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 4));
        toolbar.setBackground(LoginFrame.BG_SECONDARY);
        toolbar.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(LoginFrame.BORDER_COLOR),
                BorderFactory.createEmptyBorder(8, 10, 8, 10)));

        LoginFrame.styleTextField(searchField);
        searchField.addActionListener(e -> searchIncident());

        JButton searchBtn = new JButton("Search");
        LoginFrame.stylePrimaryButton(searchBtn);
        searchBtn.addActionListener(e -> searchIncident());

        severityFilterCombo = new JComboBox<>(new String[] { "ALL", "LOW", "MEDIUM", "HIGH", "CRITICAL" });
        LoginFrame.styleComboBox(severityFilterCombo);
        severityFilterCombo.addActionListener(e -> {
            if (!updatingFilters) {
                filterBySeverity();
            }
        });

        statusFilterCombo = new JComboBox<>(new String[] { "ALL", "OPEN", "IN_PROGRESS", "RESOLVED", "CLOSED" });
        LoginFrame.styleComboBox(statusFilterCombo);
        statusFilterCombo.addActionListener(e -> {
            if (!updatingFilters) {
                filterByStatus();
            }
        });

        JButton clearBtn = new JButton("Reset");
        LoginFrame.styleSecondaryButton(clearBtn);
        clearBtn.addActionListener(e -> {
            clearFields();
            loadIncidents();
        });

        toolbar.add(LoginFrame.createFieldLabel("Search:"));
        toolbar.add(searchField);
        toolbar.add(searchBtn);
        toolbar.add(LoginFrame.createFieldLabel("Severity:"));
        toolbar.add(severityFilterCombo);
        toolbar.add(LoginFrame.createFieldLabel("Status:"));
        toolbar.add(statusFilterCombo);
        toolbar.add(clearBtn);
        topPanel.add(toolbar, BorderLayout.SOUTH);
        add(topPanel, BorderLayout.NORTH);

        tableModel = new DefaultTableModel(
                new Object[] { "ID", "Title", "Type", "Status", "Severity", "Risk", "Source", "Asset", "Reported At" },
                0) {
            @Override
            public boolean isCellEditable(int row, int column) {
                return false;
            }
        };
        incidentTable.setModel(tableModel);
        incidentTable.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        LoginFrame.styleTable(incidentTable);
        incidentTable.getColumnModel().getColumn(4).setCellRenderer(new SeverityCellRenderer());

        add(LoginFrame.createDarkScrollPane(incidentTable), BorderLayout.CENTER);

        JPanel footer = new JPanel(new FlowLayout(FlowLayout.RIGHT, 10, 0));
        footer.setOpaque(false);

        JButton viewBtn = new JButton("View Details");
        LoginFrame.styleSecondaryButton(viewBtn);
        viewBtn.addActionListener(e -> viewIncident());

        updateButton = new JButton("Update Incident");
        LoginFrame.stylePrimaryButton(updateButton);
        updateButton.addActionListener(e -> updateIncident());
        boolean canEdit = currentUser != null
                && (currentUser.hasRole(UserRole.ADMIN) || currentUser.hasRole(UserRole.SECURITY_ANALYST));
        updateButton.setVisible(canEdit);

        JButton refreshBtn = new JButton("Refresh");
        LoginFrame.styleAccentOutlineButton(refreshBtn);
        refreshBtn.addActionListener(e -> loadIncidents());

        footer.add(refreshBtn);
        footer.add(viewBtn);
        footer.add(updateButton);
        add(footer, BorderLayout.SOUTH);

        if (currentUser != null) {
            loadIncidents();
        }
    }

    /**
     * Loads role-scoped incidents from IncidentService and refreshes the table.
     */
    public void loadIncidents() {
        try {
            displayedIncidents = (currentUser != null)
                    ? incidentService.getAllIncidents(currentUser)
                    : incidentService.getAllIncidents();
            refreshTable();
        } catch (RuntimeException ex) {
            JOptionPane.showMessageDialog(this, ex.getMessage(), "Load Incidents Error", JOptionPane.ERROR_MESSAGE);
        }
    }

    /**
     * Displays detailed information (including subtype fields) for the selected incident.
     */
    public void viewIncident() {
        Incident selected = getSelectedIncident();
        if (selected == null) {
            JOptionPane.showMessageDialog(this, "Select an incident row first.", "No Selection",
                    JOptionPane.INFORMATION_MESSAGE);
            return;
        }
        try {
            Incident fresh = (currentUser != null)
                    ? incidentService.getIncidentById(currentUser, selected.getIncidentId())
                    : incidentService.getIncidentById(selected.getIncidentId());
            if (fresh == null) {
                JOptionPane.showMessageDialog(this, "Incident no longer exists.", "Not Found",
                        JOptionPane.WARNING_MESSAGE);
                loadIncidents();
                return;
            }
            JTextArea detailArea = new JTextArea(formatIncidentDetails(fresh), 16, 48);
            detailArea.setEditable(false);
            LoginFrame.styleTextArea(detailArea);
            JOptionPane.showMessageDialog(this, LoginFrame.createDarkScrollPane(detailArea),
                    "Incident #" + fresh.getIncidentId() + " Details", JOptionPane.PLAIN_MESSAGE);
        } catch (RuntimeException ex) {
            JOptionPane.showMessageDialog(this, ex.getMessage(), "Access Error", JOptionPane.ERROR_MESSAGE);
        }
    }

    /**
     * Opens an edit dialog to update the selected incident via IncidentService (RBAC-enforced).
     */
    public void updateIncident() {
        Incident selected = getSelectedIncident();
        if (selected == null) {
            JOptionPane.showMessageDialog(this, "Select an incident to update.", "No Selection",
                    JOptionPane.INFORMATION_MESSAGE);
            return;
        }
        openUpdateDialog(selected);
    }

    /**
     * Searches accessible incidents matching the search field text and active filters.
     */
    public void searchIncident() {
        applyCombinedFilters();
    }

    /**
     * Filters displayed incidents by selected Severity combined with active search/status filters.
     */
    public void filterBySeverity() {
        applyCombinedFilters();
    }

    /**
     * Filters displayed incidents by selected IncidentStatus combined with active search/severity filters.
     */
    public void filterByStatus() {
        applyCombinedFilters();
    }

    private void applyCombinedFilters() {
        String query = searchField.getText() != null ? searchField.getText().trim() : "";
        String sevChoice = (String) severityFilterCombo.getSelectedItem();
        String statusChoice = (String) statusFilterCombo.getSelectedItem();
        boolean hasSev = sevChoice != null && !"ALL".equals(sevChoice);
        boolean hasStatus = statusChoice != null && !"ALL".equals(statusChoice);

        try {
            if (currentUser == null) {
                if (hasSev && !hasStatus && query.isEmpty()) {
                    displayedIncidents = incidentService.getIncidentsBySeverity(Severity.valueOf(sevChoice));
                } else {
                    displayedIncidents = incidentService.getAllIncidents();
                }
            } else if (!query.isEmpty()) {
                displayedIncidents = incidentService.searchIncidents(currentUser, query);
            } else if (hasSev && !hasStatus) {
                displayedIncidents = incidentService.getIncidentsBySeverity(currentUser, Severity.valueOf(sevChoice));
            } else if (hasStatus && !hasSev) {
                displayedIncidents = incidentService.getIncidentsByStatus(currentUser, IncidentStatus.valueOf(statusChoice));
            } else {
                displayedIncidents = incidentService.getAllIncidents(currentUser);
            }

            if (hasSev) {
                Severity targetSev = Severity.valueOf(sevChoice);
                displayedIncidents = displayedIncidents.stream()
                        .filter(inc -> inc.getSeverity() == targetSev)
                        .toList();
            }
            if (hasStatus) {
                IncidentStatus targetStatus = IncidentStatus.valueOf(statusChoice);
                displayedIncidents = displayedIncidents.stream()
                        .filter(inc -> inc.getStatus() == targetStatus)
                        .toList();
            }
            refreshTable();
        } catch (RuntimeException ex) {
            JOptionPane.showMessageDialog(this, ex.getMessage(), "Filter Error", JOptionPane.ERROR_MESSAGE);
        }
    }

    private void refreshTable() {
        tableModel.setRowCount(0);
        for (Incident inc : displayedIncidents) {
            tableModel.addRow(new Object[] {
                    inc.getIncidentId(),
                    inc.getTitle(),
                    inc.getIncidentType(),
                    inc.getStatus(),
                    inc.getSeverity(),
                    inc.getRiskScore(),
                    inc.getSourceAddress() != null ? inc.getSourceAddress() : "-",
                    inc.getAffectedAsset() != null ? inc.getAffectedAsset() : "-",
                    inc.getReportedAt() != null ? inc.getReportedAt().format(TIME_FMT) : "-"
            });
        }
    }

    private void clearFields() {
        updatingFilters = true;
        try {
            searchField.setText("");
            severityFilterCombo.setSelectedIndex(0);
            statusFilterCombo.setSelectedIndex(0);
        } finally {
            updatingFilters = false;
        }
    }

    private Incident getSelectedIncident() {
        int row = incidentTable.getSelectedRow();
        if (row < 0 || row >= displayedIncidents.size()) {
            return null;
        }
        return displayedIncidents.get(row);
    }

    private void openUpdateDialog(Incident inc) {
        JDialog dialog = new JDialog(SwingUtilities.getWindowAncestor(this),
                "Update Incident #" + inc.getIncidentId(), java.awt.Dialog.ModalityType.APPLICATION_MODAL);
        dialog.setSize(500, 480);
        dialog.setLocationRelativeTo(this);

        JPanel panel = new JPanel(new GridBagLayout());
        panel.setBackground(LoginFrame.BG_SECONDARY);
        panel.setBorder(BorderFactory.createEmptyBorder(16, 18, 16, 18));
        GridBagConstraints gbc = new GridBagConstraints();
        gbc.insets = new Insets(5, 6, 5, 6);
        gbc.fill = GridBagConstraints.HORIZONTAL;

        JTextField titleFld = new JTextField(inc.getTitle(), 22);
        JTextArea descArea = new JTextArea(inc.getDescription(), 4, 22);
        JTextField sourceFld = new JTextField(inc.getSourceAddress() != null ? inc.getSourceAddress() : "", 22);
        JTextField assetFld = new JTextField(inc.getAffectedAsset() != null ? inc.getAffectedAsset() : "", 22);
        JComboBox<IncidentStatus> statusCombo = new JComboBox<>(IncidentStatus.values());
        statusCombo.setSelectedItem(inc.getStatus());

        LoginFrame.styleTextField(titleFld);
        LoginFrame.styleTextArea(descArea);
        LoginFrame.styleTextField(sourceFld);
        LoginFrame.styleTextField(assetFld);
        LoginFrame.styleComboBox(statusCombo);

        LoginFrame.addFormRow(panel, gbc, 0, "Title:", titleFld);
        gbc.gridx = 0;
        gbc.gridy = 1;
        gbc.weightx = 0.35;
        panel.add(LoginFrame.createFieldLabel("Description:"), gbc);
        gbc.gridx = 1;
        gbc.weightx = 0.65;
        panel.add(LoginFrame.createDarkScrollPane(descArea), gbc);
        LoginFrame.addFormRow(panel, gbc, 2, "Source Address:", sourceFld);
        LoginFrame.addFormRow(panel, gbc, 3, "Affected Asset:", assetFld);
        LoginFrame.addFormRow(panel, gbc, 4, "Status:", statusCombo);

        // Optional subtype-specific editable fields
        JTextField sub1 = new JTextField(22);
        JTextField sub2 = new JTextField(22);
        JTextField sub3 = new JTextField(22);
        LoginFrame.styleTextField(sub1);
        LoginFrame.styleTextField(sub2);
        LoginFrame.styleTextField(sub3);

        if (inc instanceof PhishingIncident p) {
            sub1.setText(nonNull(p.getSenderEmail()));
            sub2.setText(nonNull(p.getSuspiciousUrl()));
            sub3.setText(nonNull(p.getEmailSubject()));
            LoginFrame.addFormRow(panel, gbc, 5, "Sender Email:", sub1);
            LoginFrame.addFormRow(panel, gbc, 6, "Suspicious URL:", sub2);
            LoginFrame.addFormRow(panel, gbc, 7, "Email Subject:", sub3);
        } else if (inc instanceof MalwareIncident m) {
            sub1.setText(nonNull(m.getMalwareName()));
            sub2.setText(nonNull(m.getMalwareType()));
            sub3.setText(nonNull(m.getInfectedFilePath()));
            LoginFrame.addFormRow(panel, gbc, 5, "Malware Name:", sub1);
            LoginFrame.addFormRow(panel, gbc, 6, "Malware Type:", sub2);
            LoginFrame.addFormRow(panel, gbc, 7, "Infected File Path:", sub3);
        } else if (inc instanceof UnauthorizedAccessIncident u) {
            sub1.setText(nonNull(u.getAccessType()));
            sub2.setText(nonNull(u.getTargetResource()));
            sub3.setText(nonNull(u.getAttemptedBy()));
            LoginFrame.addFormRow(panel, gbc, 5, "Access Type:", sub1);
            LoginFrame.addFormRow(panel, gbc, 6, "Target Resource:", sub2);
            LoginFrame.addFormRow(panel, gbc, 7, "Attempted By:", sub3);
        }

        JPanel btnRow = new JPanel(new FlowLayout(FlowLayout.RIGHT, 10, 0));
        btnRow.setOpaque(false);
        JButton cancelBtn = new JButton("Cancel");
        LoginFrame.styleSecondaryButton(cancelBtn);
        cancelBtn.addActionListener(e -> dialog.dispose());

        JButton saveBtn = new JButton("Save Changes");
        LoginFrame.stylePrimaryButton(saveBtn);
        saveBtn.addActionListener(e -> {
            try {
                IncidentStatus newStatus = (IncidentStatus) statusCombo.getSelectedItem();
                Incident updated = buildUpdatedIncident(inc, titleFld.getText(), descArea.getText(),
                        newStatus, sourceFld.getText(), assetFld.getText(),
                        sub1.getText(), sub2.getText(), sub3.getText());
                boolean ok = (currentUser != null)
                        ? incidentService.updateIncident(currentUser, updated)
                        : incidentService.updateIncident(updated);
                if (ok) {
                    dialog.dispose();
                    loadIncidents();
                    if (onDataChanged != null) {
                        onDataChanged.run();
                    }
                }
            } catch (RuntimeException ex) {
                JOptionPane.showMessageDialog(dialog, ex.getMessage(), "Update Error", JOptionPane.ERROR_MESSAGE);
            }
        });

        btnRow.add(cancelBtn);
        btnRow.add(saveBtn);
        gbc.gridx = 0;
        gbc.gridy = 8;
        gbc.gridwidth = 2;
        gbc.insets = new Insets(12, 6, 4, 6);
        panel.add(btnRow, gbc);

        dialog.setContentPane(panel);
        dialog.setVisible(true);
    }

    private static Incident buildUpdatedIncident(Incident original, String title, String desc,
                                                   IncidentStatus status, String source, String asset,
                                                   String sub1, String sub2, String sub3) {
        if (original instanceof PhishingIncident) {
            return new PhishingIncident(original.getIncidentId(), title, desc, status, original.getSeverity(),
                    original.getReportedAt(), emptyToNull(source), emptyToNull(asset), original.getRiskScore(),
                    emptyToNull(sub1), emptyToNull(sub2), emptyToNull(sub3));
        }
        if (original instanceof MalwareIncident) {
            return new MalwareIncident(original.getIncidentId(), title, desc, status, original.getSeverity(),
                    original.getReportedAt(), emptyToNull(source), emptyToNull(asset), original.getRiskScore(),
                    emptyToNull(sub1), emptyToNull(sub2), emptyToNull(sub3));
        }
        return new UnauthorizedAccessIncident(original.getIncidentId(), title, desc, status, original.getSeverity(),
                original.getReportedAt(), emptyToNull(source), emptyToNull(asset), original.getRiskScore(),
                emptyToNull(sub1), emptyToNull(sub2), emptyToNull(sub3));
    }

    private static String formatIncidentDetails(Incident inc) {
        StringBuilder sb = new StringBuilder();
        sb.append("Incident ID: ").append(inc.getIncidentId()).append('\n');
        sb.append("Title: ").append(inc.getTitle()).append('\n');
        sb.append("Type: ").append(inc.getIncidentType()).append('\n');
        sb.append("Status: ").append(inc.getStatus()).append('\n');
        sb.append("Severity: ").append(inc.getSeverity()).append('\n');
        sb.append("Risk Score: ").append(inc.getRiskScore()).append("/100\n");
        sb.append("Reported At: ").append(inc.getReportedAt()).append('\n');
        sb.append("Source Address: ").append(nonNullOrDash(inc.getSourceAddress())).append('\n');
        sb.append("Affected Asset: ").append(nonNullOrDash(inc.getAffectedAsset())).append('\n');
        sb.append("Description:\n").append(inc.getDescription()).append("\n\n");

        if (inc instanceof PhishingIncident p) {
            sb.append("--- Phishing Details ---\n");
            sb.append("Sender Email: ").append(nonNullOrDash(p.getSenderEmail())).append('\n');
            sb.append("Suspicious URL: ").append(nonNullOrDash(p.getSuspiciousUrl())).append('\n');
            sb.append("Email Subject: ").append(nonNullOrDash(p.getEmailSubject())).append('\n');
        } else if (inc instanceof MalwareIncident m) {
            sb.append("--- Malware Details ---\n");
            sb.append("Malware Name: ").append(nonNullOrDash(m.getMalwareName())).append('\n');
            sb.append("Malware Type: ").append(nonNullOrDash(m.getMalwareType())).append('\n');
            sb.append("Infected File Path: ").append(nonNullOrDash(m.getInfectedFilePath())).append('\n');
        } else if (inc instanceof UnauthorizedAccessIncident u) {
            sb.append("--- Unauthorized Access Details ---\n");
            sb.append("Access Type: ").append(nonNullOrDash(u.getAccessType())).append('\n');
            sb.append("Target Resource: ").append(nonNullOrDash(u.getTargetResource())).append('\n');
            sb.append("Attempted By: ").append(nonNullOrDash(u.getAttemptedBy())).append('\n');
        }
        return sb.toString();
    }

    private static String nonNull(String s) {
        return s == null ? "" : s;
    }

    private static String nonNullOrDash(String s) {
        return (s == null || s.isBlank()) ? "-" : s;
    }

    private static String emptyToNull(String s) {
        return (s == null || s.isBlank()) ? null : s.trim();
    }

    // Package-private test helpers
    int getDisplayedRowCount() {
        return tableModel.getRowCount();
    }

    void setSearchText(String query) {
        searchField.setText(query);
    }

    void selectSeverityFilter(String severity) {
        severityFilterCombo.setSelectedItem(severity);
    }

    void selectStatusFilter(String status) {
        statusFilterCombo.setSelectedItem(status);
    }

    boolean isUpdateButtonVisible() {
        return updateButton.isVisible();
    }

    private static final class SeverityCellRenderer extends DefaultTableCellRenderer {
        @Override
        public Component getTableCellRendererComponent(JTable table, Object value, boolean isSelected,
                                                       boolean hasFocus, int row, int column) {
            Component c = super.getTableCellRendererComponent(table, value, isSelected, hasFocus, row, column);
            if (!isSelected && value instanceof Severity sev) {
                setForeground(LoginFrame.severityColor(sev));
                setFont(LoginFrame.FONT_BOLD);
            } else if (!isSelected) {
                setForeground(LoginFrame.TEXT_PRIMARY);
            }
            return c;
        }
    }
}
