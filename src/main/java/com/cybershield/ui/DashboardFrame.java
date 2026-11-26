package com.cybershield.ui;

import com.cybershield.enums.IncidentStatus;
import com.cybershield.enums.Severity;
import com.cybershield.enums.UserRole;
import com.cybershield.model.User;
import com.cybershield.service.AuditService;
import com.cybershield.service.AuthService;
import com.cybershield.service.DashboardService;
import com.cybershield.service.IncidentService;
import com.cybershield.service.InvestigationService;
import com.cybershield.service.UserService;
import java.awt.BorderLayout;
import java.awt.CardLayout;
import java.awt.Color;
import java.awt.Component;
import java.awt.Cursor;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.GridLayout;
import java.awt.Insets;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.awt.event.WindowAdapter;
import java.awt.event.WindowEvent;
import java.time.format.DateTimeFormatter;
import java.util.Arrays;
import java.util.EnumMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import javax.swing.BorderFactory;
import javax.swing.Box;
import javax.swing.BoxLayout;
import javax.swing.JButton;
import javax.swing.JDialog;
import javax.swing.JFrame;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JPasswordField;
import javax.swing.JTable;
import javax.swing.SwingConstants;
import javax.swing.table.DefaultTableModel;

/**
 * Main CyberShield cybersecurity dashboard frame with role-based navigation and statistics.
 */
public class DashboardFrame extends JFrame {

    static final String PANEL_OVERVIEW = "OVERVIEW";
    static final String PANEL_REPORT = "REPORT";
    static final String PANEL_INCIDENTS = "INCIDENTS";
    static final String PANEL_INVESTIGATIONS = "INVESTIGATIONS";
    static final String PANEL_USERS = "USERS";
    static final String PANEL_AUDIT = "AUDIT";
    static final String PANEL_COMPLETION_HISTORY = "COMPLETION_HISTORY";

    private static final DateTimeFormatter COMPLETION_TIME_FMT =
            DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");

    private final DashboardService dashboardService;
    private final User currentUser;
    private final JLabel totalIncidentLabel;
    private final JLabel totalUserLabel;

    private final AuthService authService;
    private final UserService userService;
    private final IncidentService incidentService;
    private final InvestigationService investigationService;
    private final AuditService auditService;
    private final Runnable onLogoutCallback;
    private final Runnable onExitCallback;

    private JPanel sidebarPanel;
    private JPanel contentCardsPanel;
    private CardLayout cardLayout;
    private final Map<String, JButton> navButtons = new LinkedHashMap<>();
    private final Map<IncidentStatus, JLabel> statusValueLabels = new EnumMap<>(IncidentStatus.class);
    private final Map<Severity, JLabel> severityValueLabels = new EnumMap<>(Severity.class);

    private JLabel openCountCardLabel;
    private JLabel criticalCountCardLabel;
    private String currentPanelKey = PANEL_OVERVIEW;
    private boolean loggingOut;
    private boolean dialogsEnabled = true;

    private ReportIncidentPanel reportIncidentPanel;
    private IncidentManagementPanel incidentManagementPanel;
    private InvestigationPanel investigationPanel;
    private UserManagementPanel userManagementPanel;
    private AuditLogPanel auditLogPanel;
    private JTable completionHistoryTable;
    private DefaultTableModel completionHistoryTableModel;

    /**
     * Parameterless constructor preserving UML signature.
     */
    public DashboardFrame() {
        this(null, null, null, null, null, new DashboardService(), null, null, null);
    }

    /**
     * Dependency-injection constructor without explicit database/lifecycle callbacks.
     */
    public DashboardFrame(User currentUser,
                          AuthService authService, UserService userService,
                          IncidentService incidentService, InvestigationService investigationService,
                          DashboardService dashboardService, AuditService auditService) {
        this(currentUser, authService, userService, incidentService, investigationService,
                dashboardService, auditService, null, null);
    }

    /**
     * Dependency-injection constructor wired from LoginFrame with authenticated user and shared services.
     */
    public DashboardFrame(User currentUser,
                          AuthService authService, UserService userService,
                          IncidentService incidentService, InvestigationService investigationService,
                          DashboardService dashboardService, AuditService auditService,
                          Runnable onLogoutCallback, Runnable onExitCallback) {
        if (dashboardService == null) {
            throw new IllegalArgumentException("DashboardService cannot be null.");
        }
        this.currentUser = currentUser;
        this.authService = authService;
        this.userService = userService;
        this.incidentService = incidentService;
        this.investigationService = investigationService;
        this.dashboardService = dashboardService;
        this.auditService = auditService;
        this.onLogoutCallback = onLogoutCallback;
        this.onExitCallback = onExitCallback;

        this.totalIncidentLabel = new JLabel("0");
        this.totalUserLabel = new JLabel("0");
        initializeUI();
    }

    /**
     * Builds the main dashboard layout, sidebar navigation, overview cards, and feature panels.
     */
    public void initializeUI() {
        ThemeManager.applyGlobalTheme();
        ThemeManager.styleFrame(this);
        setTitle("CyberShield — Smart Cyber Incident Management & Threat Analysis");
        setDefaultCloseOperation(JFrame.DISPOSE_ON_CLOSE);
        setMinimumSize(new Dimension(1080, 680));
        setSize(1240, 780);
        setLocationRelativeTo(null);

        addWindowListener(new WindowAdapter() {
            @Override
            public void windowClosing(WindowEvent e) {
                if (!loggingOut) {
                    if (authService != null && currentUser != null) {
                        try {
                            authService.logout(currentUser);
                        } catch (RuntimeException ignored) {
                            // Best-effort logout audit on window close.
                        }
                    }
                    if (onExitCallback != null) {
                        onExitCallback.run();
                    }
                }
            }
        });

        JPanel root = new JPanel(new BorderLayout());
        root.setBackground(ThemeManager.BACKGROUND);

        root.add(buildHeaderBar(), BorderLayout.NORTH);

        sidebarPanel = new JPanel();
        sidebarPanel.setBackground(ThemeManager.SIDEBAR);
        sidebarPanel.setPreferredSize(new Dimension(238, 0));
        sidebarPanel.setBorder(BorderFactory.createMatteBorder(0, 0, 0, 1, ThemeManager.BORDER));
        sidebarPanel.setLayout(new BoxLayout(sidebarPanel, BoxLayout.Y_AXIS));
        root.add(sidebarPanel, BorderLayout.WEST);

        cardLayout = new CardLayout();
        contentCardsPanel = new JPanel(cardLayout);
        contentCardsPanel.setBackground(ThemeManager.BACKGROUND);

        contentCardsPanel.add(buildOverviewPanel(), PANEL_OVERVIEW);
        setupFeaturePanels();

        root.add(contentCardsPanel, BorderLayout.CENTER);
        setContentPane(root);

        setupNavigation();
        loadDashboard();
    }

    /**
     * Loads initial dashboard statistics and displays the overview panel.
     */
    public void loadDashboard() {
        refreshDashboard();
        navigateToPanel(PANEL_OVERVIEW);
    }

    /**
     * Refreshes dashboard statistics and reloads active data panels.
     */
    public void refreshDashboard() {
        updateStatistics();
        if (incidentManagementPanel != null) {
            incidentManagementPanel.loadIncidents();
        }
        if (investigationPanel != null) {
            investigationPanel.refreshInvestigationTable();
        }
        if (userManagementPanel != null) {
            userManagementPanel.loadUsers();
        }
        if (auditLogPanel != null) {
            auditLogPanel.loadAuditLogs();
        }
        if (completionHistoryTableModel != null) {
            refreshCompletionHistory();
        }
    }

    /**
     * UML-signature navigation method defaulting to the currently selected or overview panel.
     */
    public void navigateToPanel() {
        navigateToPanel(currentPanelKey != null ? currentPanelKey : PANEL_OVERVIEW);
    }

    /**
     * Navigates to the specified panel key while enforcing session and role authorization.
     */
    public void navigateToPanel(String panelKey) {
        if (!verifyActiveSession()) {
            return;
        }
        if (panelKey == null || panelKey.isBlank()) {
            panelKey = PANEL_OVERVIEW;
        }
        if (!isRoleAuthorizedForPanel(panelKey)) {
            if (dialogsEnabled) {
                JOptionPane.showMessageDialog(this,
                        "Access denied for role " + (currentUser != null ? currentUser.getRole() : "UNKNOWN"),
                        "Unauthorized Navigation", JOptionPane.ERROR_MESSAGE);
            }
            return;
        }

        this.currentPanelKey = panelKey;
        cardLayout.show(contentCardsPanel, panelKey);
        highlightActiveNavButton(panelKey);

        switch (panelKey) {
            case PANEL_OVERVIEW -> updateStatistics();
            case PANEL_INCIDENTS -> {
                if (incidentManagementPanel != null) {
                    incidentManagementPanel.loadIncidents();
                }
            }
            case PANEL_INVESTIGATIONS -> {
                if (investigationPanel != null) {
                    investigationPanel.refreshInvestigationTable();
                }
            }
            case PANEL_USERS -> {
                if (userManagementPanel != null) {
                    userManagementPanel.loadUsers();
                }
            }
            case PANEL_AUDIT -> {
                if (auditLogPanel != null) {
                    auditLogPanel.loadAuditLogs();
                }
            }
            case PANEL_COMPLETION_HISTORY -> refreshCompletionHistory();
            default -> {
                // Report panel keeps current user inputs until submitted or cleared.
            }
        }
    }

    private void updateStatistics() {
        if (currentUser == null) {
            return;
        }
        try {
            int totalIncidents = dashboardService.getTotalIncidents(currentUser);
            totalIncidentLabel.setText(String.valueOf(totalIncidents));

            Map<IncidentStatus, Integer> byStatus = dashboardService.getIncidentCountByStatus(currentUser);
            for (IncidentStatus status : IncidentStatus.values()) {
                JLabel lbl = statusValueLabels.get(status);
                if (lbl != null) {
                    lbl.setText(String.valueOf(byStatus.getOrDefault(status, 0)));
                }
            }
            openCountCardLabel.setText(String.valueOf(byStatus.getOrDefault(IncidentStatus.OPEN, 0)));

            Map<Severity, Integer> bySeverity = dashboardService.getIncidentCountBySeverity(currentUser);
            for (Severity severity : Severity.values()) {
                JLabel lbl = severityValueLabels.get(severity);
                if (lbl != null) {
                    lbl.setText(String.valueOf(bySeverity.getOrDefault(severity, 0)));
                }
            }
            criticalCountCardLabel.setText(String.valueOf(bySeverity.getOrDefault(Severity.CRITICAL, 0)));

            if (currentUser.hasRole(UserRole.REPORTER)) {
                totalUserLabel.setText("Staff Only");
            } else {
                totalUserLabel.setText(String.valueOf(dashboardService.getTotalUsers(currentUser)));
            }
        } catch (RuntimeException ex) {
            JOptionPane.showMessageDialog(this, "Failed to load dashboard metrics: " + ex.getMessage(),
                    "Dashboard Error", JOptionPane.ERROR_MESSAGE);
        }
    }

    private void setupNavigation() {
        sidebarPanel.removeAll();
        navButtons.clear();

        sidebarPanel.add(Box.createVerticalStrut(18));
        JLabel navTitle = new JLabel("   COMMAND CENTER");
        navTitle.setFont(ThemeManager.FONT_BADGE);
        navTitle.setForeground(ThemeManager.TEXT_SECONDARY);
        navTitle.setAlignmentX(Component.LEFT_ALIGNMENT);
        sidebarPanel.add(navTitle);
        sidebarPanel.add(Box.createVerticalStrut(10));

        addNavButton(PANEL_OVERVIEW, "Dashboard Overview");
        addNavButton(PANEL_REPORT, "Report Incident");
        addNavButton(PANEL_INCIDENTS,
                currentUser != null && currentUser.hasRole(UserRole.REPORTER) ? "My Incidents" : "All Incidents");

        if (isRoleAuthorizedForPanel(PANEL_INVESTIGATIONS)) {
            addNavButton(PANEL_INVESTIGATIONS, "Investigations");
        }
        if (isRoleAuthorizedForPanel(PANEL_USERS)) {
            addNavButton(PANEL_USERS, "User Management");
        }
        if (isRoleAuthorizedForPanel(PANEL_AUDIT)) {
            addNavButton(PANEL_AUDIT, "Audit Logs");
        }
        if (isRoleAuthorizedForPanel(PANEL_COMPLETION_HISTORY)) {
            addNavButton(PANEL_COMPLETION_HISTORY, "Completion History");
        }

        sidebarPanel.add(Box.createVerticalGlue());
        sidebarPanel.revalidate();
        sidebarPanel.repaint();
    }

    private void addNavButton(String key, String label) {
        JButton btn = new JButton(label);
        btn.setAlignmentX(Component.LEFT_ALIGNMENT);
        btn.setMaximumSize(new Dimension(Integer.MAX_VALUE, 44));
        btn.setHorizontalAlignment(SwingConstants.LEFT);
        btn.setIconTextGap(12);
        btn.setFont(ThemeManager.FONT_BOLD);
        btn.setFocusPainted(false);
        btn.setContentAreaFilled(true);
        btn.setBorder(BorderFactory.createEmptyBorder(10, 18, 10, 14));
        btn.setBackground(ThemeManager.SIDEBAR);
        btn.setForeground(ThemeManager.TEXT_PRIMARY);
        btn.setIcon(ThemeManager.createNavIcon(key, ThemeManager.TEXT_SECONDARY, 16));
        btn.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
        btn.setOpaque(true);
        btn.addActionListener(e -> navigateToPanel(key));
        btn.addMouseListener(new MouseAdapter() {
            @Override
            public void mouseEntered(MouseEvent e) {
                if (!key.equals(currentPanelKey)) {
                    btn.setBackground(ThemeManager.CARD);
                    btn.setForeground(ThemeManager.PRIMARY_GREEN);
                    btn.setIcon(ThemeManager.createNavIcon(key, ThemeManager.PRIMARY_GREEN, 16));
                }
            }

            @Override
            public void mouseExited(MouseEvent e) {
                if (!key.equals(currentPanelKey)) {
                    btn.setBackground(ThemeManager.SIDEBAR);
                    btn.setForeground(ThemeManager.TEXT_PRIMARY);
                    btn.setIcon(ThemeManager.createNavIcon(key, ThemeManager.TEXT_SECONDARY, 16));
                }
            }
        });
        navButtons.put(key, btn);
        sidebarPanel.add(btn);
        sidebarPanel.add(Box.createVerticalStrut(4));
    }

    private void highlightActiveNavButton(String activeKey) {
        for (Map.Entry<String, JButton> entry : navButtons.entrySet()) {
            String key = entry.getKey();
            boolean active = key.equals(activeKey);
            JButton btn = entry.getValue();
            btn.setBackground(active ? ThemeManager.GLASS_SURFACE : ThemeManager.SIDEBAR);
            btn.setForeground(active ? ThemeManager.PRIMARY_GREEN : ThemeManager.TEXT_PRIMARY);
            btn.setIcon(ThemeManager.createNavIcon(
                    key, active ? ThemeManager.PRIMARY_GREEN : ThemeManager.TEXT_SECONDARY, 16));
            btn.setBorder(active
                    ? BorderFactory.createCompoundBorder(
                            BorderFactory.createMatteBorder(0, 4, 0, 0, ThemeManager.PRIMARY_GREEN),
                            BorderFactory.createEmptyBorder(10, 14, 10, 14))
                    : BorderFactory.createEmptyBorder(10, 18, 10, 14));
        }
    }

    private JPanel buildHeaderBar() {
        JPanel header = new JPanel(new BorderLayout());
        header.setBackground(ThemeManager.HEADER_BG);
        header.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createMatteBorder(0, 0, 1, 0, ThemeManager.BORDER),
                BorderFactory.createEmptyBorder(10, 20, 10, 20)));

        JPanel brandPanel = new JPanel(new FlowLayout(FlowLayout.LEFT, 10, 2));
        brandPanel.setOpaque(false);
        JLabel logoLbl = new JLabel(ThemeManager.createShieldLogoIcon(28));
        JPanel textBrand = new JPanel(new GridLayout(2, 1, 0, 1));
        textBrand.setOpaque(false);
        JLabel brand = new JLabel("CYBERSHIELD");
        brand.setFont(ThemeManager.FONT_BRAND);
        brand.setForeground(ThemeManager.PRIMARY_GREEN);
        JLabel sub = new JLabel("Threat Analysis & Incident Command");
        sub.setFont(ThemeManager.FONT_SMALL);
        sub.setForeground(ThemeManager.TEXT_SECONDARY);
        textBrand.add(brand);
        textBrand.add(sub);
        brandPanel.add(logoLbl);
        brandPanel.add(textBrand);
        header.add(brandPanel, BorderLayout.WEST);

        JPanel rightPanel = new JPanel(new FlowLayout(FlowLayout.RIGHT, 8, 2));
        rightPanel.setOpaque(false);

        String userSummary = currentUser != null
                ? currentUser.getFullName() + "  •  " + currentUser.getRole()
                : "Guest Session";
        JPanel userPill = ThemeManager.createGlassCard(null, 10, new Insets(5, 12, 5, 12));
        JLabel userBadge = new JLabel(userSummary);
        userBadge.setFont(ThemeManager.FONT_BOLD);
        userBadge.setForeground(ThemeManager.PRIMARY_GREEN);
        userPill.add(userBadge, BorderLayout.CENTER);

        JButton changePassBtn = new JButton("Change Password");
        ThemeManager.styleSecondaryButton(changePassBtn);
        ThemeManager.compactToolbarButton(changePassBtn);
        changePassBtn.addActionListener(e -> openChangePasswordDialog());

        JButton refreshBtn = new JButton("Refresh");
        ThemeManager.styleGhostButton(refreshBtn);
        ThemeManager.compactToolbarButton(refreshBtn);
        refreshBtn.addActionListener(e -> refreshDashboard());

        JButton logoutBtn = new JButton("Logout");
        ThemeManager.styleDangerButton(logoutBtn);
        ThemeManager.compactToolbarButton(logoutBtn);
        logoutBtn.addActionListener(e -> handleLogout());

        rightPanel.add(userPill);
        rightPanel.add(changePassBtn);
        rightPanel.add(refreshBtn);
        rightPanel.add(logoutBtn);
        header.add(rightPanel, BorderLayout.EAST);
        return header;
    }

    private JPanel buildOverviewPanel() {
        JPanel overview = ThemeManager.createBackdropPanel(new BorderLayout(0, 16));
        overview.setBorder(BorderFactory.createEmptyBorder(20, 24, 20, 24));

        JPanel hdrGroup = new JPanel(new BorderLayout(0, 4));
        hdrGroup.setOpaque(false);
        JLabel title = new JLabel("Security Operations Overview");
        ThemeManager.styleTitleLabel(title);
        JLabel subtitle = new JLabel(
                "Real-time threat posture, incident triage breakdown, and command center shortcuts");
        ThemeManager.styleSubtitleLabel(subtitle);
        hdrGroup.add(title, BorderLayout.NORTH);
        hdrGroup.add(subtitle, BorderLayout.SOUTH);
        overview.add(hdrGroup, BorderLayout.NORTH);

        JPanel body = new JPanel(new GridBagLayout());
        body.setOpaque(false);
        GridBagConstraints gbc = new GridBagConstraints();
        gbc.insets = new Insets(0, 0, 14, 0);
        gbc.fill = GridBagConstraints.BOTH;
        gbc.weightx = 1.0;

        // Top KPI glass cards
        JPanel kpiGrid = new JPanel(new GridLayout(1, 4, 14, 0));
        kpiGrid.setOpaque(false);

        openCountCardLabel = new JLabel("0");
        criticalCountCardLabel = new JLabel("0");
        kpiGrid.add(createStatCard(
                currentUser != null && currentUser.hasRole(UserRole.REPORTER) ? "My Incidents" : "Total Incidents",
                totalIncidentLabel, ThemeManager.PRIMARY_GREEN));
        kpiGrid.add(createStatCard("Total Users", totalUserLabel, ThemeManager.SECONDARY_GREEN));
        kpiGrid.add(createStatCard("Open Incidents", openCountCardLabel, ThemeManager.WARNING));
        kpiGrid.add(createStatCard("Critical Incidents", criticalCountCardLabel, ThemeManager.DANGER));

        gbc.gridx = 0;
        gbc.gridy = 0;
        gbc.weighty = 0.26;
        body.add(kpiGrid, gbc);

        // Middle breakdowns: Status & Severity glass cards
        JPanel breakdownGrid = new JPanel(new GridLayout(1, 2, 14, 0));
        breakdownGrid.setOpaque(false);

        JPanel statusCard = ThemeManager.createGlassCard();
        statusCard.setLayout(new GridLayout(5, 2, 8, 10));
        JLabel statusHdr = new JLabel("Incidents by Status");
        ThemeManager.styleSectionHeader(statusHdr);
        statusCard.add(statusHdr);
        statusCard.add(new JLabel(""));
        for (IncidentStatus st : IncidentStatus.values()) {
            JLabel nameLbl = new JLabel(st.name());
            nameLbl.setFont(ThemeManager.FONT_BOLD);
            nameLbl.setForeground(ThemeManager.TEXT_SECONDARY);
            JLabel valLbl = new JLabel("0", SwingConstants.RIGHT);
            valLbl.setFont(ThemeManager.FONT_HEADER);
            valLbl.setForeground(ThemeManager.TEXT_PRIMARY);
            statusValueLabels.put(st, valLbl);
            statusCard.add(nameLbl);
            statusCard.add(valLbl);
        }

        JPanel severityCard = ThemeManager.createGlassCard();
        severityCard.setLayout(new GridLayout(5, 2, 8, 10));
        JLabel sevHdr = new JLabel("Incidents by Severity");
        ThemeManager.styleSectionHeader(sevHdr);
        severityCard.add(sevHdr);
        severityCard.add(new JLabel(""));
        for (Severity sev : Severity.values()) {
            JLabel nameLbl = new JLabel(sev.name());
            nameLbl.setFont(ThemeManager.FONT_BOLD);
            nameLbl.setForeground(ThemeManager.severityColor(sev));
            JLabel valLbl = new JLabel("0", SwingConstants.RIGHT);
            valLbl.setFont(ThemeManager.FONT_HEADER);
            valLbl.setForeground(ThemeManager.severityColor(sev));
            severityValueLabels.put(sev, valLbl);
            severityCard.add(nameLbl);
            severityCard.add(valLbl);
        }

        breakdownGrid.add(statusCard);
        breakdownGrid.add(severityCard);
        gbc.gridy = 1;
        gbc.weighty = 0.54;
        body.add(breakdownGrid, gbc);

        // Quick Actions glass card
        JPanel actionsCard = ThemeManager.createGlassCard(null, 14, new Insets(12, 18, 12, 18));
        actionsCard.setLayout(new FlowLayout(FlowLayout.LEFT, 12, 4));
        JLabel quickLbl = ThemeManager.createFieldLabel("Quick Actions:");
        actionsCard.add(quickLbl);

        JButton quickReport = new JButton("Report Incident");
        ThemeManager.stylePrimaryButton(quickReport);
        quickReport.addActionListener(e -> navigateToPanel(PANEL_REPORT));
        actionsCard.add(quickReport);

        JButton quickIncidents = new JButton("Browse Incidents");
        ThemeManager.styleSecondaryButton(quickIncidents);
        quickIncidents.addActionListener(e -> navigateToPanel(PANEL_INCIDENTS));
        actionsCard.add(quickIncidents);

        if (isRoleAuthorizedForPanel(PANEL_INVESTIGATIONS)) {
            JButton quickInv = new JButton("Open Investigations");
            ThemeManager.styleSecondaryButton(quickInv);
            quickInv.addActionListener(e -> navigateToPanel(PANEL_INVESTIGATIONS));
            actionsCard.add(quickInv);
        }
        if (isRoleAuthorizedForPanel(PANEL_USERS)) {
            JButton quickUsers = new JButton("Manage Users");
            ThemeManager.styleSecondaryButton(quickUsers);
            quickUsers.addActionListener(e -> navigateToPanel(PANEL_USERS));
            actionsCard.add(quickUsers);
        }

        gbc.gridy = 2;
        gbc.weighty = 0.20;
        gbc.insets = new Insets(0, 0, 0, 0);
        body.add(actionsCard, gbc);

        overview.add(body, BorderLayout.CENTER);
        return overview;
    }

    private void setupFeaturePanels() {
        if (incidentService != null) {
            reportIncidentPanel = new ReportIncidentPanel(incidentService, currentUser, this::refreshDashboard);
            contentCardsPanel.add(reportIncidentPanel, PANEL_REPORT);

            incidentManagementPanel = new IncidentManagementPanel(incidentService, currentUser, this::refreshDashboard);
            contentCardsPanel.add(incidentManagementPanel, PANEL_INCIDENTS);
        }
        if (investigationService != null && isRoleAuthorizedForPanel(PANEL_INVESTIGATIONS)) {
            investigationPanel = new InvestigationPanel(
                    investigationService, userService, currentUser, this::refreshDashboard);
            contentCardsPanel.add(investigationPanel, PANEL_INVESTIGATIONS);
        }
        if (userService != null && isRoleAuthorizedForPanel(PANEL_USERS)) {
            userManagementPanel = new UserManagementPanel(userService, currentUser, this::refreshDashboard);
            contentCardsPanel.add(userManagementPanel, PANEL_USERS);
        }
        if (auditService != null && isRoleAuthorizedForPanel(PANEL_AUDIT)) {
            auditLogPanel = new AuditLogPanel(auditService, currentUser);
            contentCardsPanel.add(auditLogPanel, PANEL_AUDIT);
        }
        if (investigationService != null && isRoleAuthorizedForPanel(PANEL_COMPLETION_HISTORY)) {
            contentCardsPanel.add(buildCompletionHistoryPanel(), PANEL_COMPLETION_HISTORY);
        }
    }

    private JPanel buildCompletionHistoryPanel() {
        JPanel panel = ThemeManager.createBackdropPanel(new BorderLayout(0, 14));
        panel.setBorder(BorderFactory.createEmptyBorder(18, 22, 18, 22));

        JPanel headerRow = new JPanel(new BorderLayout(12, 0));
        headerRow.setOpaque(false);

        JPanel titleGroup = new JPanel(new BorderLayout(0, 4));
        titleGroup.setOpaque(false);
        JLabel title = new JLabel("Investigation Completion History");
        ThemeManager.styleTitleLabel(title);
        JLabel subtitle = new JLabel(
                "Administrator-only audit view tracking investigation completion attribution and timestamps.");
        ThemeManager.styleSubtitleLabel(subtitle);
        titleGroup.add(title, BorderLayout.NORTH);
        titleGroup.add(subtitle, BorderLayout.SOUTH);

        JButton refreshBtn = new JButton("Refresh");
        ThemeManager.styleGhostButton(refreshBtn);
        refreshBtn.addActionListener(e -> refreshCompletionHistory());

        JPanel btnWrapper = new JPanel(new FlowLayout(FlowLayout.RIGHT, 0, 0));
        btnWrapper.setOpaque(false);
        btnWrapper.add(refreshBtn);

        headerRow.add(titleGroup, BorderLayout.CENTER);
        headerRow.add(btnWrapper, BorderLayout.EAST);
        panel.add(headerRow, BorderLayout.NORTH);

        completionHistoryTableModel = new DefaultTableModel(
                new Object[] {
                        "Investigation ID",
                        "Incident ID",
                        "Started By (Analyst ID)",
                        "Completed By (User ID & Name)",
                        "Started At",
                        "Completed At",
                        "Final Status"
                },
                0) {
            @Override
            public boolean isCellEditable(int row, int column) {
                return false;
            }
        };
        completionHistoryTable = new JTable(completionHistoryTableModel);
        ThemeManager.styleTable(completionHistoryTable);

        panel.add(ThemeManager.createDarkScrollPane(completionHistoryTable), BorderLayout.CENTER);
        refreshCompletionHistory();
        return panel;
    }

    private void refreshCompletionHistory() {
        if (investigationService == null || completionHistoryTableModel == null || currentUser == null) {
            return;
        }
        try {
            List<InvestigationService.CompletionRecord> records =
                    investigationService.getCompletionHistory(currentUser);
            completionHistoryTableModel.setRowCount(0);
            for (InvestigationService.CompletionRecord record : records) {
                String completedBy = record.completedByUserId() != null
                        ? record.completedByUserId() + " - " + record.completedByFullName()
                        : "-";
                completionHistoryTableModel.addRow(new Object[] {
                        record.investigationId(),
                        record.incidentId(),
                        record.startedByAnalystId(),
                        completedBy,
                        record.startedAt() != null ? record.startedAt().format(COMPLETION_TIME_FMT) : "-",
                        record.completedAt() != null ? record.completedAt().format(COMPLETION_TIME_FMT) : "-",
                        record.finalStatus() != null ? record.finalStatus() : "-"
                });
            }
        } catch (RuntimeException ex) {
            if (dialogsEnabled) {
                JOptionPane.showMessageDialog(this, ex.getMessage(),
                        "Completion History Access Error", JOptionPane.ERROR_MESSAGE);
            }
        }
    }

    private JPanel createStatCard(String label, JLabel valueLabel, Color accent) {
        JPanel card = ThemeManager.createGlassCard(accent, 14, new Insets(16, 18, 16, 18));
        card.setLayout(new BorderLayout(0, 8));

        JLabel titleLbl = new JLabel(label);
        titleLbl.setFont(ThemeManager.FONT_BOLD);
        titleLbl.setForeground(ThemeManager.TEXT_SECONDARY);

        valueLabel.setFont(ThemeManager.FONT_KPI);
        valueLabel.setForeground(ThemeManager.TEXT_PRIMARY);

        card.add(titleLbl, BorderLayout.NORTH);
        card.add(valueLabel, BorderLayout.CENTER);
        return card;
    }

    private boolean isRoleAuthorizedForPanel(String panelKey) {
        if (currentUser == null) {
            return PANEL_OVERVIEW.equals(panelKey);
        }
        return switch (panelKey) {
            case PANEL_OVERVIEW, PANEL_REPORT, PANEL_INCIDENTS -> true;
            case PANEL_INVESTIGATIONS ->
                    currentUser.hasRole(UserRole.ADMIN) || currentUser.hasRole(UserRole.SECURITY_ANALYST);
            case PANEL_USERS, PANEL_AUDIT, PANEL_COMPLETION_HISTORY -> currentUser.hasRole(UserRole.ADMIN);
            default -> false;
        };
    }

    private boolean verifyActiveSession() {
        if (authService == null || currentUser == null) {
            return true;
        }
        User sessionUser = authService.getCurrentUser();
        if (sessionUser == null || sessionUser.getPersonId() != currentUser.getPersonId()) {
            if (dialogsEnabled) {
                JOptionPane.showMessageDialog(this, "Your session has ended. Please sign in again.",
                        "Session Expired", JOptionPane.WARNING_MESSAGE);
            }
            reopenLoginFrame();
            return false;
        }
        return true;
    }

    private void openChangePasswordDialog() {
        if (authService == null || currentUser == null) {
            return;
        }
        JDialog dialog = new JDialog(this, "Change Password", true);
        ThemeManager.styleDialog(dialog);
        dialog.setSize(430, 290);
        dialog.setLocationRelativeTo(this);

        JPanel backdrop = ThemeManager.createBackdropPanel(new BorderLayout());
        backdrop.setBorder(BorderFactory.createEmptyBorder(14, 14, 14, 14));

        JPanel panel = ThemeManager.createGlassCard(ThemeManager.PRIMARY_GREEN, 14, new Insets(16, 18, 16, 18));
        panel.setLayout(new GridBagLayout());
        GridBagConstraints gbc = new GridBagConstraints();
        gbc.insets = new Insets(6, 6, 6, 6);
        gbc.fill = GridBagConstraints.HORIZONTAL;

        JPasswordField oldField = new JPasswordField(18);
        JPasswordField newField = new JPasswordField(18);
        JPasswordField confirmField = new JPasswordField(18);
        ThemeManager.stylePasswordField(oldField);
        ThemeManager.stylePasswordField(newField);
        ThemeManager.stylePasswordField(confirmField);

        ThemeManager.addFormRow(panel, gbc, 0, "Current Password:", oldField);
        ThemeManager.addFormRow(panel, gbc, 1, "New Password (min 8):", newField);
        ThemeManager.addFormRow(panel, gbc, 2, "Confirm Password:", confirmField);

        JPanel btnRow = new JPanel(new FlowLayout(FlowLayout.RIGHT, 10, 0));
        btnRow.setOpaque(false);
        JButton cancelBtn = new JButton("Cancel");
        ThemeManager.styleSecondaryButton(cancelBtn);
        cancelBtn.addActionListener(e -> dialog.dispose());

        JButton saveBtn = new JButton("Update Password");
        ThemeManager.stylePrimaryButton(saveBtn);
        saveBtn.addActionListener(e -> {
            char[] oldChars = oldField.getPassword();
            char[] newChars = newField.getPassword();
            char[] confChars = confirmField.getPassword();
            try {
                if (!Arrays.equals(newChars, confChars)) {
                    JOptionPane.showMessageDialog(dialog, "New passwords do not match.", "Validation Error",
                            JOptionPane.ERROR_MESSAGE);
                    return;
                }
                boolean changed = authService.cngPass(currentUser, currentUser.getPersonId(),
                        new String(oldChars), new String(newChars));
                if (changed) {
                    JOptionPane.showMessageDialog(dialog, "Password updated successfully.", "Success",
                            JOptionPane.INFORMATION_MESSAGE);
                    dialog.dispose();
                } else {
                    JOptionPane.showMessageDialog(dialog, "Current password is incorrect.", "Authentication Error",
                            JOptionPane.ERROR_MESSAGE);
                }
            } catch (RuntimeException ex) {
                JOptionPane.showMessageDialog(dialog, ex.getMessage(), "Error", JOptionPane.ERROR_MESSAGE);
            } finally {
                Arrays.fill(oldChars, '\0');
                Arrays.fill(newChars, '\0');
                Arrays.fill(confChars, '\0');
                oldField.setText("");
                newField.setText("");
                confirmField.setText("");
            }
        });

        btnRow.add(cancelBtn);
        btnRow.add(saveBtn);
        gbc.gridx = 0;
        gbc.gridy = 3;
        gbc.gridwidth = 2;
        panel.add(btnRow, gbc);

        backdrop.add(panel, BorderLayout.CENTER);
        dialog.setContentPane(backdrop);
        dialog.setVisible(true);
    }

    void handleLogout() {
        loggingOut = true;
        if (authService != null) {
            authService.logout(currentUser);
        }
        reopenLoginFrame();
    }

    private void reopenLoginFrame() {
        setVisible(false);
        dispose();
        if (onLogoutCallback != null) {
            onLogoutCallback.run();
        } else if (authService != null && userService != null && incidentService != null
                && investigationService != null && auditService != null) {
            LoginFrame loginFrame = new LoginFrame(
                    null, authService, userService, incidentService,
                    investigationService, dashboardService, auditService);
            loginFrame.setVisible(true);
        }
    }

    // Package-private helpers for UI automated testing
    boolean hasNavButton(String key) {
        return navButtons.containsKey(key);
    }

    String getCurrentPanelKey() {
        return currentPanelKey;
    }

    String getTotalIncidentText() {
        return totalIncidentLabel.getText();
    }

    String getTotalUserText() {
        return totalUserLabel.getText();
    }

    ReportIncidentPanel getReportIncidentPanel() {
        return reportIncidentPanel;
    }

    IncidentManagementPanel getIncidentManagementPanel() {
        return incidentManagementPanel;
    }

    InvestigationPanel getInvestigationPanel() {
        return investigationPanel;
    }

    UserManagementPanel getUserManagementPanel() {
        return userManagementPanel;
    }

    AuditLogPanel getAuditLogPanel() {
        return auditLogPanel;
    }

    JTable getCompletionHistoryTable() {
        return completionHistoryTable;
    }

    void refreshCompletionHistoryView() {
        refreshCompletionHistory();
    }

    void setDialogsEnabled(boolean enabled) {
        this.dialogsEnabled = enabled;
        if (reportIncidentPanel != null) {
            reportIncidentPanel.setDialogsEnabled(enabled);
        }
        if (incidentManagementPanel != null) {
            incidentManagementPanel.setDialogsEnabled(enabled);
        }
        if (investigationPanel != null) {
            investigationPanel.setDialogsEnabled(enabled);
        }
        if (userManagementPanel != null) {
            userManagementPanel.setDialogsEnabled(enabled);
        }
    }
}
