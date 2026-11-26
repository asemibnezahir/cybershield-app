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
import java.awt.Dimension;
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

    static final String SEARCH_BY_TITLE = "Title";
    static final String SEARCH_BY_INCIDENT_ID = "Incident ID";
    private static final DateTimeFormatter TIME_FMT = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm");

    private final IncidentService incidentService;
    private final JTable incidentTable;
    private final JTextField searchField;

    private final User currentUser;
    private final Runnable onDataChanged;

    private DefaultTableModel tableModel;
    private JComboBox<String> searchByCombo;
    private JComboBox<String> severityFilterCombo;
    private JComboBox<String> statusFilterCombo;
    private JButton updateButton;
    private List<Incident> displayedIncidents = new ArrayList<>();
    private boolean updatingFilters;
    private boolean dialogsEnabled = true;
    private String lastValidationMessage = "";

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
        setBackground(ThemeManager.BACKGROUND);
        setBorder(BorderFactory.createEmptyBorder(18, 22, 18, 22));

        JPanel topPanel = new JPanel(new BorderLayout(0, 10));
        topPanel.setOpaque(false);

        JPanel hdrGroup = new JPanel(new BorderLayout(0, 4));
        hdrGroup.setOpaque(false);
        JLabel title = new JLabel("Incident Management");
        ThemeManager.styleTitleLabel(title);
        JLabel subtitle = new JLabel(
                "Search by Title or Incident ID, filter by threat severity and status, and manage case records.");
        ThemeManager.styleSubtitleLabel(subtitle);
        hdrGroup.add(title, BorderLayout.NORTH);
        hdrGroup.add(subtitle, BorderLayout.SOUTH);
        topPanel.add(hdrGroup, BorderLayout.NORTH);

        JPanel toolbar = ThemeManager.createToolbarPanel();
        toolbar.setLayout(new GridBagLayout());
        toolbar.setBorder(BorderFactory.createEmptyBorder(8, 10, 8, 10));

        ThemeManager.styleTextField(searchField);
        searchField.setColumns(10);
        searchField.setMinimumSize(new Dimension(95, 30));
        searchField.setPreferredSize(new Dimension(145, 32));
        searchField.addActionListener(e -> searchIncident());

        searchByCombo = new JComboBox<>(new String[] { SEARCH_BY_TITLE, SEARCH_BY_INCIDENT_ID });
        ThemeManager.styleComboBox(searchByCombo);
        searchByCombo.setMinimumSize(new Dimension(96, 30));
        searchByCombo.setPreferredSize(new Dimension(110, 32));

        JButton searchBtn = new JButton("Search");
        ThemeManager.stylePrimaryButton(searchBtn);
        ThemeManager.compactToolbarButton(searchBtn);
        searchBtn.addActionListener(e -> searchIncident());

        severityFilterCombo = new JComboBox<>(new String[] { "ALL", "LOW", "MEDIUM", "HIGH", "CRITICAL" });
        ThemeManager.styleComboBox(severityFilterCombo);
        severityFilterCombo.setMinimumSize(new Dimension(88, 30));
        severityFilterCombo.setPreferredSize(new Dimension(100, 32));
        severityFilterCombo.addActionListener(e -> {
            if (!updatingFilters) {
                filterBySeverity();
            }
        });

        statusFilterCombo = new JComboBox<>(new String[] { "ALL", "OPEN", "IN_PROGRESS", "RESOLVED", "CLOSED" });
        ThemeManager.styleComboBox(statusFilterCombo);
        statusFilterCombo.setMinimumSize(new Dimension(102, 30));
        statusFilterCombo.setPreferredSize(new Dimension(118, 32));
        statusFilterCombo.addActionListener(e -> {
            if (!updatingFilters) {
                filterByStatus();
            }
        });

        JButton clearBtn = new JButton("Reset");
        ThemeManager.styleSecondaryButton(clearBtn);
        ThemeManager.compactToolbarButton(clearBtn);
        clearBtn.addActionListener(e -> {
            clearFields();
            loadIncidents();
        });

        GridBagConstraints barGbc = new GridBagConstraints();
        barGbc.gridy = 0;
        barGbc.anchor = GridBagConstraints.CENTER;

        barGbc.gridx = 0;
        barGbc.fill = GridBagConstraints.NONE;
        barGbc.weightx = 0.0;
        barGbc.insets = new Insets(0, 0, 0, 5);
        toolbar.add(ThemeManager.createFieldLabel("Search:"), barGbc);

        barGbc.gridx = 1;
        barGbc.fill = GridBagConstraints.HORIZONTAL;
        barGbc.weightx = 1.0;
        barGbc.insets = new Insets(0, 0, 0, 6);
        toolbar.add(searchField, barGbc);

        barGbc.gridx = 2;
        barGbc.fill = GridBagConstraints.NONE;
        barGbc.weightx = 0.0;
        barGbc.insets = new Insets(0, 0, 0, 5);
        toolbar.add(ThemeManager.createFieldLabel("Search By:"), barGbc);

        barGbc.gridx = 3;
        barGbc.insets = new Insets(0, 0, 0, 6);
        toolbar.add(searchByCombo, barGbc);

        barGbc.gridx = 4;
        barGbc.insets = new Insets(0, 0, 0, 5);
        toolbar.add(searchBtn, barGbc);

        barGbc.gridx = 5;
        barGbc.insets = new Insets(0, 0, 0, 8);
        toolbar.add(clearBtn, barGbc);

        barGbc.gridx = 6;
        barGbc.insets = new Insets(0, 0, 0, 5);
        toolbar.add(ThemeManager.createFieldLabel("Severity:"), barGbc);

        barGbc.gridx = 7;
        barGbc.insets = new Insets(0, 0, 0, 6);
        toolbar.add(severityFilterCombo, barGbc);

        barGbc.gridx = 8;
        barGbc.insets = new Insets(0, 0, 0, 5);
        toolbar.add(ThemeManager.createFieldLabel("Status:"), barGbc);

        barGbc.gridx = 9;
        barGbc.insets = new Insets(0, 0, 0, 0);
        toolbar.add(statusFilterCombo, barGbc);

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
        ThemeManager.styleTable(incidentTable);
        incidentTable.getColumnModel().getColumn(4).setCellRenderer(new SeverityCellRenderer());

        add(ThemeManager.createDarkScrollPane(incidentTable), BorderLayout.CENTER);

        JPanel footer = new JPanel(new FlowLayout(FlowLayout.RIGHT, 10, 0));
        footer.setOpaque(false);

        JButton viewBtn = new JButton("View Details");
        ThemeManager.styleSecondaryButton(viewBtn);
        viewBtn.addActionListener(e -> viewIncident());

        updateButton = new JButton("Update Incident");
        ThemeManager.stylePrimaryButton(updateButton);
        updateButton.addActionListener(e -> updateIncident());
        boolean canEdit = currentUser != null
                && (currentUser.hasRole(UserRole.ADMIN) || currentUser.hasRole(UserRole.SECURITY_ANALYST));
        updateButton.setVisible(canEdit);

        JButton refreshBtn = new JButton("Refresh");
        ThemeManager.styleGhostButton(refreshBtn);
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
            if (dialogsEnabled) {
                JOptionPane.showMessageDialog(this, "Select an incident row first.", "No Selection",
                        JOptionPane.INFORMATION_MESSAGE);
            }
            return;
        }
        try {
            Incident fresh = (currentUser != null)
                    ? incidentService.getIncidentById(currentUser, selected.getIncidentId())
                    : incidentService.getIncidentById(selected.getIncidentId());
            if (fresh == null) {
                if (dialogsEnabled) {
                    JOptionPane.showMessageDialog(this, "Incident no longer exists.", "Not Found",
                            JOptionPane.WARNING_MESSAGE);
                }
                loadIncidents();
                return;
            }
            if (dialogsEnabled) {
                openIncidentDetailsDialog(fresh);
            }
        } catch (RuntimeException ex) {
            if (dialogsEnabled) {
                JOptionPane.showMessageDialog(this, ex.getMessage(), "Access Error", JOptionPane.ERROR_MESSAGE);
            }
        }
    }

    private void openIncidentDetailsDialog(Incident inc) {
        JDialog dialog = new JDialog(SwingUtilities.getWindowAncestor(this),
                "Incident #" + inc.getIncidentId() + " Details", java.awt.Dialog.ModalityType.APPLICATION_MODAL);
        ThemeManager.styleDialog(dialog);
        dialog.setSize(560, 520);
        dialog.setLocationRelativeTo(this);

        JPanel backdrop = ThemeManager.createBackdropPanel(new BorderLayout(0, 12));
        backdrop.setBorder(BorderFactory.createEmptyBorder(16, 18, 16, 18));

        JPanel hdr = ThemeManager.createGlassCard(ThemeManager.severityColor(inc.getSeverity()),
                12, new Insets(12, 16, 12, 16));
        hdr.setLayout(new BorderLayout(0, 4));
        JLabel titleLbl = new JLabel("#" + inc.getIncidentId() + " — " + inc.getTitle());
        titleLbl.setFont(ThemeManager.FONT_HEADER);
        titleLbl.setForeground(ThemeManager.TEXT_PRIMARY);
        JLabel metaLbl = new JLabel(inc.getIncidentType() + "  •  " + inc.getStatus()
                + "  •  Severity: " + inc.getSeverity() + "  •  Risk: " + inc.getRiskScore() + "/100");
        metaLbl.setFont(ThemeManager.FONT_BOLD);
        metaLbl.setForeground(ThemeManager.severityColor(inc.getSeverity()));
        hdr.add(titleLbl, BorderLayout.NORTH);
        hdr.add(metaLbl, BorderLayout.SOUTH);
        backdrop.add(hdr, BorderLayout.NORTH);

        JTextArea detailArea = new JTextArea(formatIncidentDetails(inc), 16, 48);
        detailArea.setEditable(false);
        ThemeManager.styleTextArea(detailArea);
        backdrop.add(ThemeManager.createDarkScrollPane(detailArea), BorderLayout.CENTER);

        JPanel btnRow = new JPanel(new FlowLayout(FlowLayout.RIGHT, 0, 0));
        btnRow.setOpaque(false);
        JButton closeBtn = new JButton("Close");
        ThemeManager.styleSecondaryButton(closeBtn);
        closeBtn.addActionListener(e -> dialog.dispose());
        btnRow.add(closeBtn);
        backdrop.add(btnRow, BorderLayout.SOUTH);

        dialog.setContentPane(backdrop);
        dialog.setVisible(true);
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
     * Searches accessible incidents by Title or Incident ID combined with active filters.
     */
    public void searchIncident() {
        applyCombinedFilters(true);
    }

    /**
     * Filters displayed incidents by selected Severity combined with active search/status filters.
     */
    public void filterBySeverity() {
        applyCombinedFilters(false);
    }

    /**
     * Filters displayed incidents by selected IncidentStatus combined with active search/severity filters.
     */
    public void filterByStatus() {
        applyCombinedFilters(false);
    }

    private void applyCombinedFilters(boolean explicitSearch) {
        lastValidationMessage = "";
        String query = searchField.getText() != null ? searchField.getText().trim() : "";
        String searchMode = searchByCombo != null && searchByCombo.getSelectedItem() != null
                ? String.valueOf(searchByCombo.getSelectedItem())
                : SEARCH_BY_TITLE;
        boolean searchById = SEARCH_BY_INCIDENT_ID.equals(searchMode);

        String sevChoice = (String) severityFilterCombo.getSelectedItem();
        String statusChoice = (String) statusFilterCombo.getSelectedItem();
        boolean hasSev = sevChoice != null && !"ALL".equals(sevChoice);
        boolean hasStatus = statusChoice != null && !"ALL".equals(statusChoice);

        if (explicitSearch && query.isEmpty()) {
            String message = searchById
                    ? "Enter a positive numeric Incident ID to search, or click Reset to display all incidents."
                    : "Enter a title keyword to search, or click Reset to display all incidents.";
            showWarningMessage(message, "Validation Error");
            searchField.requestFocusInWindow();
            return;
        }

        Integer parsedIncidentId = null;
        if (!query.isEmpty() && searchById) {
            parsedIncidentId = parsePositiveIncidentId(query);
            if (parsedIncidentId == null) {
                if (explicitSearch) {
                    showWarningMessage("Incident ID must be a positive whole number (e.g., 2).",
                            "Invalid Incident ID");
                    searchField.requestFocusInWindow();
                }
                return;
            }
        }

        try {
            if (currentUser == null) {
                if (parsedIncidentId != null) {
                    Incident found = incidentService.getIncidentById(parsedIncidentId);
                    displayedIncidents = found != null ? List.of(found) : List.of();
                } else if (!query.isEmpty()) {
                    displayedIncidents = incidentService.searchIncidentsByTitle(query);
                } else if (hasSev && !hasStatus) {
                    displayedIncidents = incidentService.getIncidentsBySeverity(Severity.valueOf(sevChoice));
                } else {
                    displayedIncidents = incidentService.getAllIncidents();
                }
            } else if (parsedIncidentId != null) {
                displayedIncidents = incidentService.searchIncidentsById(currentUser, parsedIncidentId);
            } else if (!query.isEmpty()) {
                displayedIncidents = incidentService.searchIncidentsByTitle(currentUser, query);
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
            lastValidationMessage = ex.getMessage() != null ? ex.getMessage() : "Filter error.";
            if (dialogsEnabled) {
                JOptionPane.showMessageDialog(this, lastValidationMessage, "Filter Error", JOptionPane.ERROR_MESSAGE);
            }
        }
    }

    private Integer parsePositiveIncidentId(String raw) {
        try {
            int id = Integer.parseInt(raw.trim());
            return id > 0 ? id : null;
        } catch (NumberFormatException ex) {
            return null;
        }
    }

    private void showWarningMessage(String message, String title) {
        this.lastValidationMessage = message;
        if (dialogsEnabled) {
            JOptionPane.showMessageDialog(this, message, title, JOptionPane.WARNING_MESSAGE);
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
            if (searchByCombo != null && searchByCombo.getItemCount() > 0) {
                searchByCombo.setSelectedIndex(0);
            }
            severityFilterCombo.setSelectedIndex(0);
            statusFilterCombo.setSelectedIndex(0);
            lastValidationMessage = "";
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
        ThemeManager.styleDialog(dialog);
        dialog.setSize(520, 510);
        dialog.setLocationRelativeTo(this);

        JPanel backdrop = ThemeManager.createBackdropPanel(new BorderLayout());
        backdrop.setBorder(BorderFactory.createEmptyBorder(14, 14, 14, 14));

        JPanel panel = ThemeManager.createGlassCard(ThemeManager.PRIMARY_GREEN, 14, new Insets(16, 18, 16, 18));
        panel.setLayout(new GridBagLayout());
        GridBagConstraints gbc = new GridBagConstraints();
        gbc.insets = new Insets(5, 6, 5, 6);
        gbc.fill = GridBagConstraints.HORIZONTAL;

        JTextField titleFld = new JTextField(inc.getTitle(), 22);
        JTextArea descArea = new JTextArea(inc.getDescription(), 4, 22);
        JTextField sourceFld = new JTextField(inc.getSourceAddress() != null ? inc.getSourceAddress() : "", 22);
        JTextField assetFld = new JTextField(inc.getAffectedAsset() != null ? inc.getAffectedAsset() : "", 22);
        JComboBox<IncidentStatus> statusCombo = new JComboBox<>(IncidentStatus.values());
        statusCombo.setSelectedItem(inc.getStatus());

        ThemeManager.styleTextField(titleFld);
        ThemeManager.styleTextArea(descArea);
        ThemeManager.styleTextField(sourceFld);
        ThemeManager.styleTextField(assetFld);
        ThemeManager.styleComboBox(statusCombo);

        ThemeManager.addFormRow(panel, gbc, 0, "Title:", titleFld);
        gbc.gridx = 0;
        gbc.gridy = 1;
        gbc.weightx = 0.35;
        panel.add(ThemeManager.createFieldLabel("Description:"), gbc);
        gbc.gridx = 1;
        gbc.weightx = 0.65;
        panel.add(ThemeManager.createDarkScrollPane(descArea), gbc);
        ThemeManager.addFormRow(panel, gbc, 2, "Source Address:", sourceFld);
        ThemeManager.addFormRow(panel, gbc, 3, "Affected Asset:", assetFld);
        ThemeManager.addFormRow(panel, gbc, 4, "Status:", statusCombo);

        // Optional subtype-specific editable fields
        JTextField sub1 = new JTextField(22);
        JTextField sub2 = new JTextField(22);
        JTextField sub3 = new JTextField(22);
        ThemeManager.styleTextField(sub1);
        ThemeManager.styleTextField(sub2);
        ThemeManager.styleTextField(sub3);

        if (inc instanceof PhishingIncident p) {
            sub1.setText(nonNull(p.getSenderEmail()));
            sub2.setText(nonNull(p.getSuspiciousUrl()));
            sub3.setText(nonNull(p.getEmailSubject()));
            ThemeManager.addFormRow(panel, gbc, 5, "Sender Email:", sub1);
            ThemeManager.addFormRow(panel, gbc, 6, "Suspicious URL:", sub2);
            ThemeManager.addFormRow(panel, gbc, 7, "Email Subject:", sub3);
        } else if (inc instanceof MalwareIncident m) {
            sub1.setText(nonNull(m.getMalwareName()));
            sub2.setText(nonNull(m.getMalwareType()));
            sub3.setText(nonNull(m.getInfectedFilePath()));
            ThemeManager.addFormRow(panel, gbc, 5, "Malware Name:", sub1);
            ThemeManager.addFormRow(panel, gbc, 6, "Malware Type:", sub2);
            ThemeManager.addFormRow(panel, gbc, 7, "Infected File Path:", sub3);
        } else if (inc instanceof UnauthorizedAccessIncident u) {
            sub1.setText(nonNull(u.getAccessType()));
            sub2.setText(nonNull(u.getTargetResource()));
            sub3.setText(nonNull(u.getAttemptedBy()));
            ThemeManager.addFormRow(panel, gbc, 5, "Access Type:", sub1);
            ThemeManager.addFormRow(panel, gbc, 6, "Target Resource:", sub2);
            ThemeManager.addFormRow(panel, gbc, 7, "Attempted By:", sub3);
        }

        JPanel btnRow = new JPanel(new FlowLayout(FlowLayout.RIGHT, 10, 0));
        btnRow.setOpaque(false);
        JButton cancelBtn = new JButton("Cancel");
        ThemeManager.styleSecondaryButton(cancelBtn);
        cancelBtn.addActionListener(e -> dialog.dispose());

        JButton saveBtn = new JButton("Save Changes");
        ThemeManager.stylePrimaryButton(saveBtn);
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

        backdrop.add(panel, BorderLayout.CENTER);
        dialog.setContentPane(backdrop);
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

    void selectSearchBy(String searchBy) {
        searchByCombo.setSelectedItem(searchBy);
    }

    String getSelectedSearchBy() {
        return (String) searchByCombo.getSelectedItem();
    }

    void triggerSearchFieldEnter() {
        searchField.postActionEvent();
    }

    void resetSearchAndFilters() {
        clearFields();
        loadIncidents();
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

    void setDialogsEnabled(boolean enabled) {
        this.dialogsEnabled = enabled;
    }

    String getLastValidationMessage() {
        return lastValidationMessage;
    }

    JTable getIncidentTable() {
        return incidentTable;
    }

    private static final class SeverityCellRenderer extends DefaultTableCellRenderer {
        @Override
        public Component getTableCellRendererComponent(JTable table, Object value, boolean isSelected,
                                                       boolean hasFocus, int row, int column) {
            Component c = super.getTableCellRendererComponent(table, value, isSelected, hasFocus, row, column);
            setBorder(BorderFactory.createEmptyBorder(0, 10, 0, 10));
            if (isSelected) {
                setBackground(ThemeManager.TABLE_SELECTION_BG);
            } else {
                setBackground((row % 2 == 0) ? ThemeManager.TABLE_BG : ThemeManager.TABLE_ALT_ROW);
            }
            if (!isSelected && value instanceof Severity sev) {
                setForeground(ThemeManager.severityColor(sev));
                setFont(ThemeManager.FONT_BOLD);
            } else if (!isSelected) {
                setForeground(ThemeManager.TEXT_PRIMARY);
            } else {
                setForeground(ThemeManager.PRIMARY_GREEN);
            }
            return c;
        }
    }
}
