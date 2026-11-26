package com.cybershield.ui;

import com.cybershield.model.AuditLog;
import com.cybershield.model.User;
import com.cybershield.service.AuditService;
import java.awt.BorderLayout;
import java.awt.Dimension;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JComboBox;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JTable;
import javax.swing.JTextField;
import javax.swing.table.DefaultTableModel;

/**
 * Swing panel for ADMIN-only audit trail viewing, search, and action filtering.
 */
public class AuditLogPanel extends JPanel {

    private static final DateTimeFormatter TIME_FMT = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");

    private final AuditService auditService;
    private final JTable auditTable;
    private final JTextField searchField;

    private final User currentUser;
    private DefaultTableModel tableModel;
    private JComboBox<String> actionFilterCombo;
    private List<AuditLog> displayedLogs = new ArrayList<>();
    private boolean updatingActions;

    /**
     * Parameterless constructor preserving UML signature.
     */
    public AuditLogPanel() {
        this(new AuditService(), null);
    }

    /**
     * Dependency-injection constructor wired from DashboardFrame.
     */
    public AuditLogPanel(AuditService auditService, User currentUser) {
        if (auditService == null) {
            throw new IllegalArgumentException("AuditService cannot be null.");
        }
        this.auditService = auditService;
        this.currentUser = currentUser;
        this.auditTable = new JTable();
        this.searchField = new JTextField(20);
        initializeUI();
    }

    /**
     * Builds the audit log table, search bar, and action filter toolbar.
     */
    public void initializeUI() {
        setLayout(new BorderLayout(0, 14));
        setBackground(ThemeManager.BACKGROUND);
        setBorder(BorderFactory.createEmptyBorder(18, 22, 18, 22));

        JPanel topPanel = new JPanel(new BorderLayout(0, 10));
        topPanel.setOpaque(false);

        JPanel hdrGroup = new JPanel(new BorderLayout(0, 4));
        hdrGroup.setOpaque(false);
        JLabel title = new JLabel("Security Audit Logs");
        ThemeManager.styleTitleLabel(title);
        JLabel subtitle = new JLabel(
                "Immutable security audit trail tracking authentication, incident updates, investigations, and user administration.");
        ThemeManager.styleSubtitleLabel(subtitle);
        hdrGroup.add(title, BorderLayout.NORTH);
        hdrGroup.add(subtitle, BorderLayout.SOUTH);
        topPanel.add(hdrGroup, BorderLayout.NORTH);

        JPanel toolbar = ThemeManager.createToolbarPanel();
        toolbar.setLayout(new GridBagLayout());
        toolbar.setBorder(BorderFactory.createEmptyBorder(8, 10, 8, 10));

        ThemeManager.styleTextField(searchField);
        searchField.setColumns(16);
        searchField.addActionListener(e -> searchLogs());

        JButton searchBtn = new JButton("Search");
        ThemeManager.stylePrimaryButton(searchBtn);
        ThemeManager.compactToolbarButton(searchBtn);
        searchBtn.addActionListener(e -> searchLogs());

        actionFilterCombo = new JComboBox<>(new String[] { "ALL" });
        ThemeManager.styleComboBox(actionFilterCombo);
        actionFilterCombo.setPreferredSize(new Dimension(210, 32));
        actionFilterCombo.addActionListener(e -> {
            if (!updatingActions) {
                filterByAction();
            }
        });

        JButton refreshBtn = new JButton("Refresh");
        ThemeManager.styleGhostButton(refreshBtn);
        ThemeManager.compactToolbarButton(refreshBtn);
        refreshBtn.addActionListener(e -> {
            clearFields();
            loadAuditLogs();
        });

        GridBagConstraints barGbc = new GridBagConstraints();
        barGbc.gridy = 0;
        barGbc.anchor = GridBagConstraints.CENTER;

        barGbc.gridx = 0;
        barGbc.weightx = 0.0;
        barGbc.insets = new Insets(0, 0, 0, 6);
        toolbar.add(ThemeManager.createFieldLabel("Search:"), barGbc);

        barGbc.gridx = 1;
        barGbc.fill = GridBagConstraints.HORIZONTAL;
        barGbc.weightx = 1.0;
        barGbc.insets = new Insets(0, 0, 0, 6);
        toolbar.add(searchField, barGbc);

        barGbc.gridx = 2;
        barGbc.fill = GridBagConstraints.NONE;
        barGbc.weightx = 0.0;
        barGbc.insets = new Insets(0, 0, 0, 10);
        toolbar.add(searchBtn, barGbc);

        barGbc.gridx = 3;
        barGbc.insets = new Insets(0, 0, 0, 6);
        toolbar.add(ThemeManager.createFieldLabel("Action:"), barGbc);

        barGbc.gridx = 4;
        barGbc.insets = new Insets(0, 0, 0, 8);
        toolbar.add(actionFilterCombo, barGbc);

        barGbc.gridx = 5;
        barGbc.insets = new Insets(0, 0, 0, 0);
        toolbar.add(refreshBtn, barGbc);

        topPanel.add(toolbar, BorderLayout.SOUTH);
        add(topPanel, BorderLayout.NORTH);

        tableModel = new DefaultTableModel(
                new Object[] { "Log ID", "User ID", "Action", "Details", "Timestamp" }, 0) {
            @Override
            public boolean isCellEditable(int row, int column) {
                return false;
            }
        };
        auditTable.setModel(tableModel);
        ThemeManager.styleTable(auditTable);

        add(ThemeManager.createDarkScrollPane(auditTable), BorderLayout.CENTER);

        if (currentUser != null) {
            loadAuditLogs();
        }
    }

    /**
     * Loads audit logs via AuditService (ADMIN RBAC enforced) and populates filters.
     */
    public void loadAuditLogs() {
        try {
            displayedLogs = (currentUser != null)
                    ? auditService.getAllAuditLogs(currentUser)
                    : auditService.getAllAuditLogs();
            populateActionFilter(displayedLogs);
            refreshTable();
        } catch (RuntimeException ex) {
            JOptionPane.showMessageDialog(this, ex.getMessage(), "Audit Access Error", JOptionPane.ERROR_MESSAGE);
        }
    }

    /**
     * Searches audit logs by keyword combined with the active action filter.
     */
    public void searchLogs() {
        applyCombinedFilters();
    }

    /**
     * Filters audit logs by the selected action name combined with the active search query.
     */
    public void filterByAction() {
        applyCombinedFilters();
    }

    private void applyCombinedFilters() {
        String query = searchField.getText() != null ? searchField.getText().trim() : "";
        String selectedAction = (String) actionFilterCombo.getSelectedItem();
        boolean hasAction = selectedAction != null && !"ALL".equals(selectedAction);

        try {
            if (currentUser == null) {
                displayedLogs = hasAction
                        ? auditService.getLogsByAction(selectedAction)
                        : auditService.getAllAuditLogs();
            } else if (!query.isEmpty()) {
                displayedLogs = auditService.searchLogs(currentUser, query);
                if (hasAction) {
                    displayedLogs = displayedLogs.stream()
                            .filter(log -> selectedAction.equals(log.getAction()))
                            .toList();
                }
            } else if (hasAction) {
                displayedLogs = auditService.getLogsByAction(currentUser, selectedAction);
            } else {
                displayedLogs = auditService.getAllAuditLogs(currentUser);
            }
            refreshTable();
        } catch (RuntimeException ex) {
            JOptionPane.showMessageDialog(this, ex.getMessage(), "Audit Filter Error", JOptionPane.ERROR_MESSAGE);
        }
    }

    private void refreshTable() {
        tableModel.setRowCount(0);
        for (AuditLog log : displayedLogs) {
            tableModel.addRow(new Object[] {
                    log.getLogId(),
                    log.getUserId() > 0 ? log.getUserId() : "SYSTEM",
                    log.getAction(),
                    log.getDetails() != null ? log.getDetails() : "-",
                    log.getTimestamp() != null ? log.getTimestamp().format(TIME_FMT) : "-"
            });
        }
    }

    private void clearFields() {
        searchField.setText("");
        if (actionFilterCombo.getItemCount() > 0) {
            updatingActions = true;
            actionFilterCombo.setSelectedIndex(0);
            updatingActions = false;
        }
    }

    private void populateActionFilter(List<AuditLog> logs) {
        String previous = (String) actionFilterCombo.getSelectedItem();
        Set<String> actions = new LinkedHashSet<>();
        actions.add("ALL");
        for (AuditLog log : logs) {
            if (log.getAction() != null && !log.getAction().isBlank()) {
                actions.add(log.getAction());
            }
        }
        updatingActions = true;
        actionFilterCombo.removeAllItems();
        for (String action : actions) {
            actionFilterCombo.addItem(action);
        }
        if (previous != null && actions.contains(previous)) {
            actionFilterCombo.setSelectedItem(previous);
        }
        updatingActions = false;
    }

    // Package-private test helpers
    int getDisplayedRowCount() {
        return tableModel.getRowCount();
    }

    void setSearchText(String query) {
        searchField.setText(query);
    }

    void selectActionFilter(String action) {
        actionFilterCombo.setSelectedItem(action);
    }
}
