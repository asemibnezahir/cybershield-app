package com.cybershield.ui;

import com.cybershield.dao.AuditLogDAO;
import com.cybershield.dao.DatabaseConnection;
import com.cybershield.dao.IncidentDAO;
import com.cybershield.dao.InvestigationDAO;
import com.cybershield.dao.UserDAO;
import com.cybershield.enums.Severity;
import com.cybershield.model.Admin;
import com.cybershield.model.User;
import com.cybershield.security.PasswordHasher;
import com.cybershield.service.AuditService;
import com.cybershield.service.AuthService;
import com.cybershield.service.DashboardService;
import com.cybershield.service.IncidentService;
import com.cybershield.service.InvestigationService;
import com.cybershield.service.RiskAnalyzer;
import com.cybershield.service.UserService;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Component;
import java.awt.Cursor;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;
import java.awt.event.WindowAdapter;
import java.awt.event.WindowEvent;
import java.sql.Connection;
import java.time.LocalDateTime;
import java.util.Arrays;
import javax.swing.BorderFactory;
import javax.swing.Box;
import javax.swing.BoxLayout;
import javax.swing.JButton;
import javax.swing.JComboBox;
import javax.swing.JComponent;
import javax.swing.JDialog;
import javax.swing.JFrame;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JPasswordField;
import javax.swing.JScrollPane;
import javax.swing.JTable;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.SwingConstants;
import javax.swing.SwingUtilities;
import javax.swing.UIManager;
import javax.swing.border.Border;

/**
 * Application entry point and authentication frame for CyberShield.
 */
public class LoginFrame extends JFrame {

    // Shared dark cybersecurity palette used across UI frames and panels.
    static final Color BG_PRIMARY = new Color(15, 23, 42);
    static final Color BG_SECONDARY = new Color(30, 41, 59);
    static final Color BG_SIDEBAR = new Color(17, 24, 39);
    static final Color BG_INPUT = new Color(15, 23, 42);
    static final Color BORDER_COLOR = new Color(51, 65, 85);
    static final Color TEXT_PRIMARY = new Color(241, 245, 249);
    static final Color TEXT_MUTED = new Color(148, 163, 184);
    static final Color ACCENT_CYAN = new Color(56, 189, 248);
    static final Color ACCENT_BLUE = new Color(37, 99, 235);
    static final Color SUCCESS_GREEN = new Color(34, 197, 94);
    static final Color WARNING_AMBER = new Color(245, 158, 11);
    static final Color HIGH_ORANGE = new Color(249, 115, 22);
    static final Color DANGER_RED = new Color(239, 68, 68);

    static final Font FONT_TITLE = new Font("Segoe UI", Font.BOLD, 24);
    static final Font FONT_HEADER = new Font("Segoe UI", Font.BOLD, 16);
    static final Font FONT_BODY = new Font("Segoe UI", Font.PLAIN, 13);
    static final Font FONT_BOLD = new Font("Segoe UI", Font.BOLD, 13);
    static final Font FONT_SMALL = new Font("Segoe UI", Font.PLAIN, 12);

    private final AuthService authService;
    private final JTextField usernameField;
    private final JPasswordField passwordField;

    private final DatabaseConnection databaseConnection;
    private final UserService userService;
    private final IncidentService incidentService;
    private final InvestigationService investigationService;
    private final DashboardService dashboardService;
    private final AuditService auditService;

    private JLabel statusBannerLabel;
    private JButton setupAdminButton;
    private JButton loginButton;
    private DashboardFrame activeDashboardFrame;
    private boolean dialogsEnabled = true;

    /**
     * Parameterless constructor preserving UML signature and initializing shared SQLite context.
     */
    public LoginFrame() {
        this(new DatabaseConnection());
    }

    private LoginFrame(DatabaseConnection dbConnection) {
        this.databaseConnection = dbConnection;
        Connection conn = dbConnection.getConnection();
        UserDAO userDAO = new UserDAO(conn);
        IncidentDAO incidentDAO = new IncidentDAO(conn);
        InvestigationDAO investigationDAO = new InvestigationDAO(conn);
        AuditLogDAO auditLogDAO = new AuditLogDAO(conn);
        PasswordHasher passwordHasher = new PasswordHasher();

        this.auditService = new AuditService(auditLogDAO);
        this.authService = new AuthService(userDAO, passwordHasher, auditService);
        this.userService = new UserService(userDAO, passwordHasher, auditService, authService);
        this.incidentService = new IncidentService(incidentDAO, new RiskAnalyzer(), auditService, authService);
        this.investigationService = new InvestigationService(
                investigationDAO, incidentDAO, userDAO, auditService, authService);
        this.dashboardService = new DashboardService(incidentDAO, userDAO, authService);

        this.usernameField = new JTextField(22);
        this.passwordField = new JPasswordField(22);
        initializeUI();
    }

    /**
     * Dependency-injection constructor for sharing an existing Service and DatabaseConnection graph.
     */
    public LoginFrame(DatabaseConnection databaseConnection, AuthService authService, UserService userService,
                      IncidentService incidentService, InvestigationService investigationService,
                      DashboardService dashboardService, AuditService auditService) {
        if (authService == null || userService == null || incidentService == null
                || investigationService == null || dashboardService == null || auditService == null) {
            throw new IllegalArgumentException("All services must be non-null.");
        }
        this.databaseConnection = databaseConnection;
        this.authService = authService;
        this.userService = userService;
        this.incidentService = incidentService;
        this.investigationService = investigationService;
        this.dashboardService = dashboardService;
        this.auditService = auditService;

        this.usernameField = new JTextField(22);
        this.passwordField = new JPasswordField(22);
        initializeUI();
    }

    /**
     * Builds and lays out the dark cybersecurity login interface.
     */
    public void initializeUI() {
        applyDarkThemeDefaults();
        setTitle("CyberShield — Secure Authentication");
        setDefaultCloseOperation(JFrame.DISPOSE_ON_CLOSE);
        setMinimumSize(new Dimension(520, 480));
        setSize(560, 520);
        setLocationRelativeTo(null);

        addWindowListener(new WindowAdapter() {
            @Override
            public void windowClosing(WindowEvent e) {
                if (activeDashboardFrame == null && databaseConnection != null) {
                    databaseConnection.closeConnection();
                }
            }
        });

        JPanel root = new JPanel(new GridBagLayout());
        root.setBackground(BG_PRIMARY);
        root.setBorder(BorderFactory.createEmptyBorder(24, 24, 24, 24));

        JPanel card = createCardPanel();
        card.setLayout(new BorderLayout(0, 18));
        card.setPreferredSize(new Dimension(440, 410));

        // Header
        JPanel headerPanel = new JPanel();
        headerPanel.setOpaque(false);
        headerPanel.setLayout(new BoxLayout(headerPanel, BoxLayout.Y_AXIS));

        JLabel badge = new JLabel("CYBERSHIELD SOC");
        badge.setFont(new Font("Segoe UI", Font.BOLD, 11));
        badge.setForeground(ACCENT_CYAN);
        badge.setAlignmentX(Component.CENTER_ALIGNMENT);

        JLabel title = new JLabel("Smart Cyber Incident System");
        title.setFont(FONT_TITLE);
        title.setForeground(TEXT_PRIMARY);
        title.setAlignmentX(Component.CENTER_ALIGNMENT);

        JLabel subtitle = new JLabel("Sign in with your authorized account");
        subtitle.setFont(FONT_BODY);
        subtitle.setForeground(TEXT_MUTED);
        subtitle.setAlignmentX(Component.CENTER_ALIGNMENT);

        headerPanel.add(badge);
        headerPanel.add(Box.createVerticalStrut(6));
        headerPanel.add(title);
        headerPanel.add(Box.createVerticalStrut(4));
        headerPanel.add(subtitle);
        card.add(headerPanel, BorderLayout.NORTH);

        // Form body
        JPanel formPanel = new JPanel(new GridBagLayout());
        formPanel.setOpaque(false);
        GridBagConstraints gbc = new GridBagConstraints();
        gbc.insets = new Insets(6, 4, 6, 4);
        gbc.fill = GridBagConstraints.HORIZONTAL;
        gbc.weightx = 1.0;

        gbc.gridx = 0;
        gbc.gridy = 0;
        JLabel userLbl = createFieldLabel("Username");
        formPanel.add(userLbl, gbc);

        gbc.gridy = 1;
        styleTextField(usernameField);
        formPanel.add(usernameField, gbc);

        gbc.gridy = 2;
        JLabel passLbl = createFieldLabel("Password");
        formPanel.add(passLbl, gbc);

        gbc.gridy = 3;
        stylePasswordField(passwordField);
        passwordField.addActionListener(e -> handleLogin());
        formPanel.add(passwordField, gbc);

        gbc.gridy = 4;
        gbc.insets = new Insets(12, 4, 4, 4);
        statusBannerLabel = new JLabel(" ", SwingConstants.CENTER);
        statusBannerLabel.setFont(FONT_SMALL);
        statusBannerLabel.setForeground(WARNING_AMBER);
        formPanel.add(statusBannerLabel, gbc);

        card.add(formPanel, BorderLayout.CENTER);

        // Action buttons
        JPanel buttonPanel = new JPanel(new FlowLayout(FlowLayout.CENTER, 10, 0));
        buttonPanel.setOpaque(false);

        loginButton = new JButton("Sign In");
        stylePrimaryButton(loginButton);
        loginButton.addActionListener(e -> handleLogin());

        JButton clearButton = new JButton("Clear");
        styleSecondaryButton(clearButton);
        clearButton.addActionListener(e -> clearFields());

        setupAdminButton = new JButton("Initial Admin Setup");
        styleAccentOutlineButton(setupAdminButton);
        setupAdminButton.addActionListener(e -> openFirstRunAdminSetupDialog());

        buttonPanel.add(loginButton);
        buttonPanel.add(clearButton);
        buttonPanel.add(setupAdminButton);
        card.add(buttonPanel, BorderLayout.SOUTH);

        root.add(card);
        setContentPane(root);
        refreshFirstRunState();
    }

    /**
     * Validates credentials via AuthService and opens DashboardFrame on success.
     */
    public void handleLogin() {
        if (!authService.hasAnyAdmin()) {
            showMessage("No administrator account exists yet. Complete Initial Admin Setup first.");
            openFirstRunAdminSetupDialog();
            return;
        }
        if (!validateInput()) {
            return;
        }

        String username = usernameField.getText().trim();
        char[] rawPassword = passwordField.getPassword();
        String password = new String(rawPassword);
        Arrays.fill(rawPassword, '\0');

        try {
            User authenticated = authService.login(username, password);
            clearPasswordFieldOnly();
            if (authenticated == null) {
                showMessage("Invalid username or password.");
                passwordField.requestFocusInWindow();
                return;
            }
            openDashboardForUser(authenticated);
        } catch (SecurityException | IllegalArgumentException ex) {
            clearPasswordFieldOnly();
            showMessage(ex.getMessage());
        } catch (RuntimeException ex) {
            clearPasswordFieldOnly();
            showMessage("Authentication error: " + ex.getMessage());
        }
    }

    /**
     * Clears username and password input fields and status banner.
     */
    public void clearFields() {
        usernameField.setText("");
        clearPasswordFieldOnly();
        refreshFirstRunState();
        usernameField.requestFocusInWindow();
    }

    private boolean validateInput() {
        String username = usernameField.getText();
        char[] password = passwordField.getPassword();
        try {
            if (username == null || username.isBlank()) {
                showMessage("Please enter your username.");
                usernameField.requestFocusInWindow();
                return false;
            }
            if (password.length == 0) {
                showMessage("Please enter your password.");
                passwordField.requestFocusInWindow();
                return false;
            }
            return true;
        } finally {
            Arrays.fill(password, '\0');
        }
    }

    private void showMessage(String message) {
        statusBannerLabel.setForeground(DANGER_RED);
        statusBannerLabel.setText(message);
        if (dialogsEnabled) {
            JOptionPane.showMessageDialog(this, message, "CyberShield Authentication", JOptionPane.WARNING_MESSAGE);
        }
    }

    void setDialogsEnabled(boolean enabled) {
        this.dialogsEnabled = enabled;
    }

    void setLoginInputs(String username, String password) {
        usernameField.setText(username);
        passwordField.setText(password);
    }

    String getUsernameFieldText() {
        return usernameField.getText();
    }

    int getPasswordFieldLength() {
        return passwordField.getPassword().length;
    }

    String getStatusBannerText() {
        return statusBannerLabel.getText();
    }

    private void clearPasswordFieldOnly() {
        passwordField.setText("");
    }

    private void refreshFirstRunState() {
        boolean hasAdmin = authService.hasAnyAdmin();
        setupAdminButton.setVisible(!hasAdmin);
        loginButton.setEnabled(hasAdmin);
        if (!hasAdmin) {
            statusBannerLabel.setForeground(WARNING_AMBER);
            statusBannerLabel.setText("First-run setup required: create an initial administrator.");
        } else {
            statusBannerLabel.setForeground(TEXT_MUTED);
            statusBannerLabel.setText("Ready for secure login");
        }
    }

    private void openFirstRunAdminSetupDialog() {
        if (authService.hasAnyAdmin()) {
            refreshFirstRunState();
            return;
        }

        JDialog dialog = new JDialog(this, "CyberShield — Initial Administrator Setup", true);
        dialog.setSize(460, 470);
        dialog.setLocationRelativeTo(this);

        JPanel panel = new JPanel(new GridBagLayout());
        panel.setBackground(BG_SECONDARY);
        panel.setBorder(BorderFactory.createEmptyBorder(18, 20, 18, 20));

        JTextField fullNameField = new JTextField(20);
        JTextField emailField = new JTextField(20);
        JTextField contactField = new JTextField(20);
        JTextField adminUserField = new JTextField(20);
        JTextField deptField = new JTextField("Security Operations", 20);
        JPasswordField passField = new JPasswordField(20);
        JPasswordField confirmField = new JPasswordField(20);

        styleTextField(fullNameField);
        styleTextField(emailField);
        styleTextField(contactField);
        styleTextField(adminUserField);
        styleTextField(deptField);
        stylePasswordField(passField);
        stylePasswordField(confirmField);

        GridBagConstraints gbc = new GridBagConstraints();
        gbc.insets = new Insets(5, 6, 5, 6);
        gbc.fill = GridBagConstraints.HORIZONTAL;

        addFormRow(panel, gbc, 0, "Full Name:", fullNameField);
        addFormRow(panel, gbc, 1, "Email:", emailField);
        addFormRow(panel, gbc, 2, "Contact Number:", contactField);
        addFormRow(panel, gbc, 3, "Admin Username:", adminUserField);
        addFormRow(panel, gbc, 4, "Department:", deptField);
        addFormRow(panel, gbc, 5, "Password (min 8 chars):", passField);
        addFormRow(panel, gbc, 6, "Confirm Password:", confirmField);

        JPanel btnRow = new JPanel(new FlowLayout(FlowLayout.RIGHT, 10, 0));
        btnRow.setOpaque(false);
        JButton createBtn = new JButton("Create Admin");
        stylePrimaryButton(createBtn);
        JButton cancelBtn = new JButton("Cancel");
        styleSecondaryButton(cancelBtn);

        createBtn.addActionListener(e -> {
            char[] pw1 = passField.getPassword();
            char[] pw2 = confirmField.getPassword();
            try {
                if (!Arrays.equals(pw1, pw2)) {
                    JOptionPane.showMessageDialog(dialog, "Passwords do not match.", "Validation Error",
                            JOptionPane.ERROR_MESSAGE);
                    return;
                }
                String rawPassword = new String(pw1);
                Admin admin = new Admin(0, fullNameField.getText(), emailField.getText(),
                        contactField.getText(), adminUserField.getText(), "pending-hash",
                        true, LocalDateTime.now(), null, 1, deptField.getText());
                if (authService.registerInitialAdmin(admin, rawPassword)) {
                    usernameField.setText(admin.getUsername());
                    JOptionPane.showMessageDialog(dialog,
                            "Initial administrator created. You can now sign in.",
                            "Setup Complete", JOptionPane.INFORMATION_MESSAGE);
                    dialog.dispose();
                    refreshFirstRunState();
                    passwordField.requestFocusInWindow();
                }
            } catch (RuntimeException ex) {
                JOptionPane.showMessageDialog(dialog, ex.getMessage(), "Setup Error", JOptionPane.ERROR_MESSAGE);
            } finally {
                Arrays.fill(pw1, '\0');
                Arrays.fill(pw2, '\0');
                passField.setText("");
                confirmField.setText("");
            }
        });
        cancelBtn.addActionListener(e -> dialog.dispose());

        btnRow.add(cancelBtn);
        btnRow.add(createBtn);
        gbc.gridx = 0;
        gbc.gridy = 7;
        gbc.gridwidth = 2;
        gbc.insets = new Insets(14, 6, 4, 6);
        panel.add(btnRow, gbc);

        dialog.setContentPane(panel);
        dialog.setVisible(true);
    }

    private void openDashboardForUser(User authenticated) {
        Runnable reopenLogin = () -> {
            LoginFrame nextLogin = new LoginFrame(
                    databaseConnection, authService, userService, incidentService,
                    investigationService, dashboardService, auditService);
            nextLogin.setVisible(true);
        };
        Runnable closeDbOnExit = () -> {
            if (databaseConnection != null) {
                databaseConnection.closeConnection();
            }
        };
        this.activeDashboardFrame = new DashboardFrame(
                authenticated,
                authService,
                userService,
                incidentService,
                investigationService,
                dashboardService,
                auditService,
                reopenLogin,
                closeDbOnExit);
        this.activeDashboardFrame.setVisible(true);
        setVisible(false);
        dispose();
    }

    DashboardFrame getActiveDashboardFrame() {
        return activeDashboardFrame;
    }

    // --- Shared UI styling utilities for all CyberShield Swing classes ---

    static void applyDarkThemeDefaults() {
        UIManager.put("Panel.background", BG_PRIMARY);
        UIManager.put("OptionPane.background", BG_SECONDARY);
        UIManager.put("OptionPane.messageForeground", TEXT_PRIMARY);
        UIManager.put("Label.foreground", TEXT_PRIMARY);
        UIManager.put("TextField.background", BG_INPUT);
        UIManager.put("TextField.foreground", TEXT_PRIMARY);
        UIManager.put("TextField.caretForeground", ACCENT_CYAN);
        UIManager.put("PasswordField.background", BG_INPUT);
        UIManager.put("PasswordField.foreground", TEXT_PRIMARY);
        UIManager.put("PasswordField.caretForeground", ACCENT_CYAN);
        UIManager.put("TextArea.background", BG_INPUT);
        UIManager.put("TextArea.foreground", TEXT_PRIMARY);
        UIManager.put("TextArea.caretForeground", ACCENT_CYAN);
        UIManager.put("ComboBox.background", BG_INPUT);
        UIManager.put("ComboBox.foreground", TEXT_PRIMARY);
        UIManager.put("Table.background", BG_SECONDARY);
        UIManager.put("Table.foreground", TEXT_PRIMARY);
        UIManager.put("Table.selectionBackground", ACCENT_BLUE);
        UIManager.put("Table.selectionForeground", Color.WHITE);
        UIManager.put("TableHeader.background", BG_SIDEBAR);
        UIManager.put("TableHeader.foreground", ACCENT_CYAN);
        UIManager.put("ScrollPane.background", BG_SECONDARY);
    }

    static JPanel createCardPanel() {
        JPanel card = new JPanel();
        card.setBackground(BG_SECONDARY);
        Border line = BorderFactory.createLineBorder(BORDER_COLOR, 1);
        Border pad = BorderFactory.createEmptyBorder(20, 22, 20, 22);
        card.setBorder(BorderFactory.createCompoundBorder(line, pad));
        return card;
    }

    static JLabel createFieldLabel(String text) {
        JLabel label = new JLabel(text);
        label.setFont(FONT_BOLD);
        label.setForeground(TEXT_MUTED);
        return label;
    }

    static void styleTextField(JTextField field) {
        field.setFont(FONT_BODY);
        field.setBackground(BG_INPUT);
        field.setForeground(TEXT_PRIMARY);
        field.setCaretColor(ACCENT_CYAN);
        field.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(BORDER_COLOR, 1),
                BorderFactory.createEmptyBorder(7, 10, 7, 10)));
    }

    static void stylePasswordField(JPasswordField field) {
        field.setFont(FONT_BODY);
        field.setBackground(BG_INPUT);
        field.setForeground(TEXT_PRIMARY);
        field.setCaretColor(ACCENT_CYAN);
        field.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(BORDER_COLOR, 1),
                BorderFactory.createEmptyBorder(7, 10, 7, 10)));
    }

    static void styleTextArea(JTextArea area) {
        area.setFont(FONT_BODY);
        area.setBackground(BG_INPUT);
        area.setForeground(TEXT_PRIMARY);
        area.setCaretColor(ACCENT_CYAN);
        area.setLineWrap(true);
        area.setWrapStyleWord(true);
        area.setBorder(BorderFactory.createEmptyBorder(8, 10, 8, 10));
    }

    static JScrollPane createDarkScrollPane(Component view) {
        JScrollPane scroll = new JScrollPane(view);
        scroll.getViewport().setBackground(BG_SECONDARY);
        scroll.setBorder(BorderFactory.createLineBorder(BORDER_COLOR, 1));
        return scroll;
    }

    static void styleComboBox(JComboBox<?> combo) {
        combo.setFont(FONT_BODY);
        combo.setBackground(BG_INPUT);
        combo.setForeground(TEXT_PRIMARY);
    }

    static void stylePrimaryButton(JButton button) {
        styleButton(button, ACCENT_BLUE, Color.WHITE);
    }

    static void styleSecondaryButton(JButton button) {
        styleButton(button, new Color(51, 65, 85), TEXT_PRIMARY);
    }

    static void styleDangerButton(JButton button) {
        styleButton(button, new Color(185, 28, 28), Color.WHITE);
    }

    static void styleSuccessButton(JButton button) {
        styleButton(button, new Color(21, 128, 61), Color.WHITE);
    }

    static void styleAccentOutlineButton(JButton button) {
        button.setFont(FONT_BOLD);
        button.setBackground(BG_SECONDARY);
        button.setForeground(ACCENT_CYAN);
        button.setFocusPainted(false);
        button.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
        button.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(ACCENT_CYAN, 1),
                BorderFactory.createEmptyBorder(8, 14, 8, 14)));
    }

    private static void styleButton(JButton button, Color bg, Color fg) {
        button.setFont(FONT_BOLD);
        button.setBackground(bg);
        button.setForeground(fg);
        button.setFocusPainted(false);
        button.setOpaque(true);
        button.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
        button.setBorder(BorderFactory.createEmptyBorder(9, 16, 9, 16));
    }

    static void styleTable(JTable table) {
        table.setFont(FONT_BODY);
        table.setBackground(BG_SECONDARY);
        table.setForeground(TEXT_PRIMARY);
        table.setGridColor(BORDER_COLOR);
        table.setRowHeight(28);
        table.setSelectionBackground(ACCENT_BLUE);
        table.setSelectionForeground(Color.WHITE);
        table.getTableHeader().setFont(FONT_BOLD);
        table.getTableHeader().setBackground(BG_SIDEBAR);
        table.getTableHeader().setForeground(ACCENT_CYAN);
        table.getTableHeader().setReorderingAllowed(false);
    }

    static Color severityColor(Severity severity) {
        if (severity == null) {
            return TEXT_MUTED;
        }
        return switch (severity) {
            case LOW -> SUCCESS_GREEN;
            case MEDIUM -> WARNING_AMBER;
            case HIGH -> HIGH_ORANGE;
            case CRITICAL -> DANGER_RED;
        };
    }

    static void addFormRow(JPanel panel, GridBagConstraints gbc, int row, String labelText, JComponent field) {
        gbc.gridx = 0;
        gbc.gridy = row;
        gbc.gridwidth = 1;
        gbc.weightx = 0.35;
        panel.add(createFieldLabel(labelText), gbc);

        gbc.gridx = 1;
        gbc.weightx = 0.65;
        panel.add(field, gbc);
    }

    /**
     * Application entry point launching LoginFrame on the Swing Event Dispatch Thread.
     */
    public static void main(String[] args) {
        SwingUtilities.invokeLater(() -> {
            LoginFrame frame = new LoginFrame();
            frame.setVisible(true);
        });
    }
}
