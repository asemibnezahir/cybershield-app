package com.cybershield.ui;

import com.cybershield.enums.UserRole;
import com.cybershield.model.Investigation;
import com.cybershield.model.User;
import com.cybershield.service.InvestigationService;
import com.cybershield.service.UserService;
import java.awt.BorderLayout;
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
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTable;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.ListSelectionModel;
import javax.swing.table.DefaultTableModel;

/**
 * Swing panel for starting, updating, noting, reporting on, and completing investigations.
 */
public class InvestigationPanel extends JPanel {

    private static final DateTimeFormatter TIME_FMT = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm");

    private final InvestigationService investigationService;
    private final JTextArea findingsArea;
    private final JTextField incidentIdField;

    private final UserService userService;
    private final User currentUser;
    private final Runnable onDataChanged;

    private JTable investigationTable;
    private DefaultTableModel tableModel;
    private JComboBox<AnalystOption> analystCombo;
    private JTextArea notesHistoryArea;
    private JTextField noteInputField;
    private JLabel statusInfoLabel;
    private List<Investigation> investigations = new ArrayList<>();
    private Investigation currentInvestigation;
    private boolean dialogsEnabled = true;

    /**
     * Parameterless constructor preserving UML signature.
     */
    public InvestigationPanel() {
        this(new InvestigationService(), null, null, null);
    }

    /**
     * Dependency-injection constructor wired from DashboardFrame.
     */
    public InvestigationPanel(InvestigationService investigationService, UserService userService,
                              User currentUser, Runnable onDataChanged) {
        if (investigationService == null) {
            throw new IllegalArgumentException("InvestigationService cannot be null.");
        }
        this.investigationService = investigationService;
        this.userService = userService;
        this.currentUser = currentUser;
        this.onDataChanged = onDataChanged;
        this.findingsArea = new JTextArea(5, 30);
        this.incidentIdField = new JTextField(10);
        initializeUI();
    }

    /**
     * Builds the investigation workspace with list view, findings/notes editor, and controls.
     */
    public void initializeUI() {
        setLayout(new BorderLayout(0, 10));
        setBackground(ThemeManager.BACKGROUND);
        setBorder(BorderFactory.createEmptyBorder(14, 20, 14, 20));

        // Top controls: title + single aligned horizontal glass control row
        JPanel topWrapper = new JPanel(new BorderLayout(0, 8));
        topWrapper.setOpaque(false);

        JLabel title = new JLabel("Incident Investigations");
        ThemeManager.styleTitleLabel(title);
        topWrapper.add(title, BorderLayout.NORTH);

        JPanel controlBar = ThemeManager.createToolbarPanel();
        controlBar.setLayout(new GridBagLayout());
        controlBar.setBorder(BorderFactory.createEmptyBorder(8, 8, 8, 8));

        ThemeManager.styleTextField(incidentIdField);
        incidentIdField.setColumns(4);
        incidentIdField.setMinimumSize(new Dimension(50, 30));
        incidentIdField.setPreferredSize(new Dimension(68, 32));

        analystCombo = new JComboBox<>();
        ThemeManager.styleComboBox(analystCombo);
        analystCombo.setMinimumSize(new Dimension(95, 30));
        analystCombo.setPreferredSize(new Dimension(170, 32));

        JButton loadBtn = new JButton("Load by Incident ID");
        ThemeManager.styleSecondaryButton(loadBtn);
        ThemeManager.compactToolbarButton(loadBtn);
        loadBtn.addActionListener(e -> loadInvestigation());

        JButton startBtn = new JButton("Start Investigation");
        ThemeManager.stylePrimaryButton(startBtn);
        ThemeManager.compactToolbarButton(startBtn);
        startBtn.addActionListener(e -> startInvestigation());

        JButton reportBtn = new JButton("Analysis Report");
        ThemeManager.styleGhostButton(reportBtn);
        ThemeManager.compactToolbarButton(reportBtn);
        reportBtn.addActionListener(e -> showAnalysisReport());

        JButton refreshBtn = new JButton("Refresh List");
        ThemeManager.styleSecondaryButton(refreshBtn);
        ThemeManager.compactToolbarButton(refreshBtn);
        refreshBtn.addActionListener(e -> refreshInvestigationTable());

        GridBagConstraints barGbc = new GridBagConstraints();
        barGbc.gridy = 0;
        barGbc.anchor = GridBagConstraints.CENTER;
        barGbc.insets = new Insets(0, 0, 0, 5);

        barGbc.gridx = 0;
        barGbc.fill = GridBagConstraints.NONE;
        barGbc.weightx = 0.0;
        controlBar.add(ThemeManager.createFieldLabel("Incident ID:"), barGbc);

        barGbc.gridx = 1;
        barGbc.fill = GridBagConstraints.HORIZONTAL;
        barGbc.weightx = 0.15;
        controlBar.add(incidentIdField, barGbc);

        barGbc.gridx = 2;
        barGbc.fill = GridBagConstraints.NONE;
        barGbc.weightx = 0.0;
        barGbc.insets = new Insets(0, 0, 0, 8);
        controlBar.add(loadBtn, barGbc);

        barGbc.gridx = 3;
        barGbc.insets = new Insets(0, 0, 0, 5);
        controlBar.add(ThemeManager.createFieldLabel("Analyst:"), barGbc);

        barGbc.gridx = 4;
        barGbc.fill = GridBagConstraints.HORIZONTAL;
        barGbc.weightx = 0.85;
        controlBar.add(analystCombo, barGbc);

        barGbc.gridx = 5;
        barGbc.fill = GridBagConstraints.NONE;
        barGbc.weightx = 0.0;
        controlBar.add(startBtn, barGbc);

        barGbc.gridx = 6;
        controlBar.add(reportBtn, barGbc);

        barGbc.gridx = 7;
        barGbc.insets = new Insets(0, 0, 0, 0);
        controlBar.add(refreshBtn, barGbc);

        topWrapper.add(controlBar, BorderLayout.SOUTH);
        add(topWrapper, BorderLayout.NORTH);

        // Center: proportional table above, Investigation Details glass editor below
        JPanel centerPanel = new JPanel(new GridBagLayout());
        centerPanel.setOpaque(false);

        tableModel = new DefaultTableModel(
                new Object[] { "Inv ID", "Incident ID", "Analyst ID", "Status", "Started At", "Completed At", "Findings" },
                0) {
            @Override
            public boolean isCellEditable(int row, int column) {
                return false;
            }
        };
        investigationTable = new JTable(tableModel);
        investigationTable.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        ThemeManager.styleTable(investigationTable);
        investigationTable.getSelectionModel().addListSelectionListener(e -> {
            if (!e.getValueIsAdjusting()) {
                int row = investigationTable.getSelectedRow();
                if (row >= 0 && row < investigations.size()) {
                    bindInvestigation(investigations.get(row));
                }
            }
        });
        JScrollPane tableScroll = ThemeManager.createDarkScrollPane(investigationTable);
        tableScroll.setMinimumSize(new Dimension(0, 120));
        tableScroll.setPreferredSize(new Dimension(0, 180));

        GridBagConstraints centerGbc = new GridBagConstraints();
        centerGbc.gridx = 0;
        centerGbc.gridy = 0;
        centerGbc.weightx = 1.0;
        centerGbc.weighty = 0.35;
        centerGbc.fill = GridBagConstraints.BOTH;
        centerGbc.insets = new Insets(0, 0, 10, 0);
        centerPanel.add(tableScroll, centerGbc);

        // Detail/editor glass card
        JPanel editorCard = ThemeManager.createGlassCard();
        editorCard.setLayout(new GridBagLayout());
        GridBagConstraints gbc = new GridBagConstraints();
        gbc.insets = new Insets(5, 6, 5, 6);
        gbc.fill = GridBagConstraints.BOTH;

        statusInfoLabel = new JLabel("Select an investigation or enter an Incident ID.");
        statusInfoLabel.setFont(ThemeManager.FONT_BOLD);
        statusInfoLabel.setForeground(ThemeManager.PRIMARY_GREEN);
        gbc.gridx = 0;
        gbc.gridy = 0;
        gbc.gridwidth = 2;
        gbc.weightx = 1.0;
        gbc.weighty = 0.0;
        editorCard.add(statusInfoLabel, gbc);

        ThemeManager.styleTextArea(findingsArea);
        notesHistoryArea = new JTextArea(5, 30);
        notesHistoryArea.setEditable(false);
        ThemeManager.styleTextArea(notesHistoryArea);

        gbc.gridwidth = 1;
        gbc.gridy = 1;
        gbc.gridx = 0;
        gbc.weightx = 0.5;
        gbc.weighty = 0.0;
        editorCard.add(ThemeManager.createFieldLabel("Investigation Findings"), gbc);
        gbc.gridx = 1;
        editorCard.add(ThemeManager.createFieldLabel("Investigation Notes"), gbc);

        gbc.gridy = 2;
        gbc.gridx = 0;
        gbc.weighty = 1.0;
        editorCard.add(ThemeManager.createDarkScrollPane(findingsArea), gbc);
        gbc.gridx = 1;
        editorCard.add(ThemeManager.createDarkScrollPane(notesHistoryArea), gbc);

        noteInputField = new JTextField(24);
        ThemeManager.styleTextField(noteInputField);
        gbc.gridy = 3;
        gbc.gridx = 0;
        gbc.gridwidth = 2;
        gbc.weighty = 0.0;
        JPanel noteRow = new JPanel(new BorderLayout(8, 0));
        noteRow.setOpaque(false);
        noteRow.add(ThemeManager.createFieldLabel("New Note:"), BorderLayout.WEST);
        noteRow.add(noteInputField, BorderLayout.CENTER);
        JButton addNoteBtn = new JButton("Add Note");
        ThemeManager.styleSecondaryButton(addNoteBtn);
        addNoteBtn.addActionListener(e -> handleAddNote());
        noteRow.add(addNoteBtn, BorderLayout.EAST);
        editorCard.add(noteRow, gbc);

        centerGbc.gridy = 1;
        centerGbc.weighty = 0.65;
        centerGbc.insets = new Insets(0, 0, 0, 0);
        centerPanel.add(editorCard, centerGbc);
        add(centerPanel, BorderLayout.CENTER);

        // Footer actions
        JPanel footer = new JPanel(new FlowLayout(FlowLayout.RIGHT, 10, 0));
        footer.setOpaque(false);

        JButton clearBtn = new JButton("Clear");
        ThemeManager.styleSecondaryButton(clearBtn);
        clearBtn.addActionListener(e -> clearFields());

        JButton saveFindingsBtn = new JButton("Save Findings");
        ThemeManager.styleGhostButton(saveFindingsBtn);
        saveFindingsBtn.addActionListener(e -> addFinding());

        JButton completeBtn = new JButton("Complete Investigation");
        ThemeManager.stylePrimaryButton(completeBtn);
        completeBtn.addActionListener(e -> completeInvestigation());

        footer.add(clearBtn);
        footer.add(saveFindingsBtn);
        footer.add(completeBtn);
        add(footer, BorderLayout.SOUTH);

        if (currentUser != null) {
            populateAnalysts();
            refreshInvestigationTable();
        }
    }

    /**
     * Starts a new investigation for the entered incident ID and selected analyst.
     */
    public void startInvestigation() {
        Integer incidentId = parseIncidentId();
        if (incidentId == null) {
            return;
        }
        AnalystOption selectedAnalyst = (AnalystOption) analystCombo.getSelectedItem();
        int analystId = (selectedAnalyst != null)
                ? selectedAnalyst.userId
                : (currentUser != null ? currentUser.getPersonId() : 0);
        if (analystId <= 0) {
            JOptionPane.showMessageDialog(this, "Select a valid analyst.", "Validation Error",
                    JOptionPane.WARNING_MESSAGE);
            return;
        }

        try {
            Investigation started = (currentUser != null)
                    ? investigationService.startInvestigation(currentUser, incidentId, analystId)
                    : investigationService.startInvestigation(incidentId, analystId);
            bindInvestigation(started);
            refreshInvestigationTable();
            notifyDataChanged();
            showInfoDialog("Started Investigation #" + started.getInvestigationId()
                    + " for Incident #" + incidentId + " (status updated to IN_PROGRESS).",
                    "Investigation Started");
        } catch (RuntimeException ex) {
            showErrorDialog(ex.getMessage(), "Start Investigation Error");
        }
    }

    /**
     * Saves updated findings for the active investigation.
     */
    public void addFinding() {
        if (!validateInput()) {
            return;
        }
        try {
            int invId = currentInvestigation.getInvestigationId();
            String findingText = findingsArea.getText().trim();
            if (currentUser != null) {
                investigationService.addFinding(currentUser, invId, findingText);
                bindInvestigation(investigationService.getInvestigationById(currentUser, invId));
            } else {
                investigationService.addFinding(invId, findingText);
                bindInvestigation(investigationService.getInvestigationById(invId));
            }
            refreshInvestigationTable();
            notifyDataChanged();
            showInfoDialog("Findings saved.", "Investigation Updated");
        } catch (RuntimeException ex) {
            showErrorDialog(ex.getMessage(), "Save Findings Error");
        }
    }

    /**
     * Completes the active investigation and resolves the linked incident.
     */
    public void completeInvestigation() {
        if (currentInvestigation == null) {
            showInfoDialog("Load or select an investigation first.", "No Selection");
            return;
        }
        try {
            int invId = currentInvestigation.getInvestigationId();
            boolean ok = (currentUser != null)
                    ? investigationService.completeInvestigation(currentUser, invId)
                    : investigationService.completeInvestigation(invId);
            if (ok) {
                if (currentUser != null) {
                    bindInvestigation(investigationService.getInvestigationById(currentUser, invId));
                } else {
                    bindInvestigation(investigationService.getInvestigationById(invId));
                }
                refreshInvestigationTable();
                notifyDataChanged();
                showInfoDialog("Investigation #" + invId + " completed and linked incident resolved.",
                        "Investigation Completed");
            }
        } catch (RuntimeException ex) {
            showErrorDialog(ex.getMessage(), "Complete Investigation Error");
        }
    }

    /**
     * Loads the latest investigation for the entered Incident ID.
     */
    public void loadInvestigation() {
        Integer incidentId = parseIncidentId();
        if (incidentId == null) {
            return;
        }
        if (currentUser == null) {
            return;
        }
        try {
            Investigation found = investigationService.getInvestigationByIncidentId(currentUser, incidentId);
            if (found == null) {
                currentInvestigation = null;
                findingsArea.setText("");
                notesHistoryArea.setText("");
                statusInfoLabel.setForeground(ThemeManager.WARNING);
                statusInfoLabel.setText("No investigation exists yet for Incident #" + incidentId);
                return;
            }
            bindInvestigation(found);
        } catch (RuntimeException ex) {
            JOptionPane.showMessageDialog(this, ex.getMessage(), "Load Investigation Error",
                    JOptionPane.ERROR_MESSAGE);
        }
    }

    private boolean validateInput() {
        if (currentInvestigation == null) {
            JOptionPane.showMessageDialog(this, "Load or start an investigation first.", "Validation Error",
                    JOptionPane.WARNING_MESSAGE);
            return false;
        }
        if (findingsArea.getText() == null || findingsArea.getText().isBlank()) {
            JOptionPane.showMessageDialog(this, "Findings text cannot be blank.", "Validation Error",
                    JOptionPane.WARNING_MESSAGE);
            findingsArea.requestFocusInWindow();
            return false;
        }
        return true;
    }

    private void clearFields() {
        currentInvestigation = null;
        incidentIdField.setText("");
        findingsArea.setText("");
        notesHistoryArea.setText("");
        noteInputField.setText("");
        investigationTable.clearSelection();
        statusInfoLabel.setForeground(ThemeManager.PRIMARY_GREEN);
        statusInfoLabel.setText("Select an investigation or enter an Incident ID.");
    }

    void refreshInvestigationTable() {
        if (currentUser == null) {
            return;
        }
        try {
            populateAnalysts();
            investigations = investigationService.getAllInvestigations(currentUser);
            tableModel.setRowCount(0);
            for (Investigation inv : investigations) {
                String findingsPreview = inv.getFindings() != null ? inv.getFindings() : "";
                if (findingsPreview.length() > 50) {
                    findingsPreview = findingsPreview.substring(0, 47) + "...";
                }
                boolean isCompleted = inv.getCompletedAt() != null;
                tableModel.addRow(new Object[] {
                        inv.getInvestigationId(),
                        inv.getIncidentId(),
                        inv.getAnalystId(),
                        isCompleted ? "COMPLETED" : "IN PROGRESS",
                        inv.getStartedAt() != null ? inv.getStartedAt().format(TIME_FMT) : "-",
                        isCompleted ? inv.getCompletedAt().format(TIME_FMT) : "-",
                        findingsPreview
                });
            }
        } catch (RuntimeException ex) {
            JOptionPane.showMessageDialog(this, ex.getMessage(), "Load Error", JOptionPane.ERROR_MESSAGE);
        }
    }

    private void handleAddNote() {
        if (currentInvestigation == null) {
            JOptionPane.showMessageDialog(this, "Load or select an investigation first.", "No Selection",
                    JOptionPane.WARNING_MESSAGE);
            return;
        }
        String note = noteInputField.getText();
        if (note == null || note.isBlank()) {
            JOptionPane.showMessageDialog(this, "Enter a note before adding.", "Validation Error",
                    JOptionPane.WARNING_MESSAGE);
            return;
        }
        try {
            int invId = currentInvestigation.getInvestigationId();
            investigationService.addNote(currentUser, invId, note);
            noteInputField.setText("");
            bindInvestigation(investigationService.getInvestigationById(currentUser, invId));
            refreshInvestigationTable();
        } catch (RuntimeException ex) {
            JOptionPane.showMessageDialog(this, ex.getMessage(), "Add Note Error", JOptionPane.ERROR_MESSAGE);
        }
    }

    private void showAnalysisReport() {
        Integer incidentId = parseIncidentId();
        if (incidentId == null || currentUser == null) {
            return;
        }
        try {
            String report = investigationService.generateAnalysisReport(currentUser, incidentId);
            JTextArea reportArea = new JTextArea(report, 18, 52);
            reportArea.setEditable(false);
            ThemeManager.styleTextArea(reportArea);
            JScrollPane scroll = ThemeManager.createDarkScrollPane(reportArea);
            JOptionPane.showMessageDialog(this, scroll, "Threat Analysis Report — Incident #" + incidentId,
                    JOptionPane.PLAIN_MESSAGE);
        } catch (RuntimeException ex) {
            JOptionPane.showMessageDialog(this, ex.getMessage(), "Report Error", JOptionPane.ERROR_MESSAGE);
        }
    }

    private void populateAnalysts() {
        analystCombo.removeAllItems();
        if (currentUser == null) {
            return;
        }
        if (currentUser.hasRole(UserRole.SECURITY_ANALYST)) {
            analystCombo.addItem(new AnalystOption(currentUser.getPersonId(),
                    currentUser.getFullName() + " (" + currentUser.getUsername() + ")"));
            analystCombo.setEnabled(false);
            return;
        }
        if (userService != null) {
            for (User staff : userService.getAssignableAnalysts(currentUser)) {
                analystCombo.addItem(new AnalystOption(staff.getPersonId(),
                        staff.getFullName() + " [" + staff.getRole() + "]"));
            }
            analystCombo.setEnabled(true);
        }
    }

    private void bindInvestigation(Investigation inv) {
        this.currentInvestigation = inv;
        if (inv == null) {
            return;
        }
        incidentIdField.setText(String.valueOf(inv.getIncidentId()));
        findingsArea.setText(inv.getFindings() != null ? inv.getFindings() : "");
        notesHistoryArea.setText(inv.getNotes() != null ? inv.getNotes() : "");
        if (inv.getCompletedAt() != null) {
            statusInfoLabel.setForeground(ThemeManager.PRIMARY_GREEN);
            statusInfoLabel.setText("Investigation #" + inv.getInvestigationId()
                    + " (Incident #" + inv.getIncidentId() + ") — COMPLETED at "
                    + inv.getCompletedAt().format(TIME_FMT));
        } else {
            statusInfoLabel.setForeground(ThemeManager.WARNING);
            statusInfoLabel.setText("Investigation #" + inv.getInvestigationId()
                    + " (Incident #" + inv.getIncidentId() + ") — IN PROGRESS");
        }
    }

    private Integer parseIncidentId() {
        String text = incidentIdField.getText();
        if (text == null || text.isBlank()) {
            JOptionPane.showMessageDialog(this, "Enter an Incident ID.", "Validation Error",
                    JOptionPane.WARNING_MESSAGE);
            incidentIdField.requestFocusInWindow();
            return null;
        }
        try {
            int id = Integer.parseInt(text.trim());
            if (id <= 0) {
                throw new NumberFormatException();
            }
            return id;
        } catch (NumberFormatException ex) {
            JOptionPane.showMessageDialog(this, "Incident ID must be a positive integer.", "Validation Error",
                    JOptionPane.WARNING_MESSAGE);
            incidentIdField.requestFocusInWindow();
            return null;
        }
    }

    private void notifyDataChanged() {
        if (onDataChanged != null) {
            onDataChanged.run();
        }
    }

    // Package-private helpers for UI automated testing
    void setIncidentIdText(String id) {
        incidentIdField.setText(id);
    }

    void setFindingsText(String text) {
        findingsArea.setText(text);
    }

    void setNoteAndAdd(String note) {
        noteInputField.setText(note);
        handleAddNote();
    }

    Investigation getCurrentInvestigation() {
        return currentInvestigation;
    }

    JTable getInvestigationTable() {
        return investigationTable;
    }

    void setDialogsEnabled(boolean enabled) {
        this.dialogsEnabled = enabled;
    }

    private void showInfoDialog(String message, String title) {
        if (dialogsEnabled) {
            JOptionPane.showMessageDialog(this, message, title, JOptionPane.INFORMATION_MESSAGE);
        }
    }

    private void showErrorDialog(String message, String title) {
        if (dialogsEnabled) {
            JOptionPane.showMessageDialog(this, message, title, JOptionPane.ERROR_MESSAGE);
        }
    }

    private record AnalystOption(int userId, String label) {
        @Override
        public String toString() {
            return label;
        }
    }
}
