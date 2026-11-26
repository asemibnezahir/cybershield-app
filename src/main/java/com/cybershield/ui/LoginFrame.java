package com.cybershield.ui;

import com.cybershield.dao.AuditLogDAO;
import com.cybershield.dao.DatabaseConnection;
import com.cybershield.dao.IncidentDAO;
import com.cybershield.dao.InvestigationDAO;
import com.cybershield.dao.UserDAO;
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
import java.awt.Component;
import java.awt.Dimension;
import java.awt.FlowLayout;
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
import javax.swing.JDialog;
import javax.swing.JFrame;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JPasswordField;
import javax.swing.JTextField;
import javax.swing.SwingConstants;
import javax.swing.SwingUtilities;

/**
 * Application entry point and authentication frame for CyberShield.
 */
public class LoginFrame extends JFrame {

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
     * Builds and lays out the dark black & emerald glassmorphism login interface.
     */
    public void initializeUI() {
        ThemeManager.applyGlobalTheme();
        ThemeManager.styleFrame(this);
        setTitle("CyberShield — Secure Authentication");
        setDefaultCloseOperation(JFrame.DISPOSE_ON_CLOSE);
        setMinimumSize(new Dimension(540, 520));
        setSize(580, 560);
        setLocationRelativeTo(null);

        addWindowListener(new WindowAdapter() {
            @Override
            public void windowClosing(WindowEvent e) {
                if (activeDashboardFrame == null && databaseConnection != null) {
                    databaseConnection.closeConnection();
                }
            }
        });

        JPanel root = ThemeManager.createBackdropPanel(new GridBagLayout());
        root.setBorder(BorderFactory.createEmptyBorder(24, 24, 24, 24));

        JPanel card = ThemeManager.createGlassCard(ThemeManager.PRIMARY_GREEN, 16, new Insets(24, 28, 24, 28));
        card.setLayout(new BorderLayout(0, 18));
        card.setPreferredSize(new Dimension(460, 455));

        // Header
        JPanel headerPanel = new JPanel();
        headerPanel.setOpaque(false);
        headerPanel.setLayout(new BoxLayout(headerPanel, BoxLayout.Y_AXIS));

        JLabel logoLbl = new JLabel(ThemeManager.createShieldLogoIcon(42));
        logoLbl.setAlignmentX(Component.CENTER_ALIGNMENT);

        JLabel badge = new JLabel("CYBERSHIELD SOC");
        badge.setFont(ThemeManager.FONT_BADGE);
        badge.setForeground(ThemeManager.PRIMARY_GREEN);
        badge.setAlignmentX(Component.CENTER_ALIGNMENT);

        JLabel title = new JLabel("Smart Cyber Incident System");
        title.setFont(ThemeManager.FONT_TITLE);
        title.setForeground(ThemeManager.TEXT_PRIMARY);
        title.setAlignmentX(Component.CENTER_ALIGNMENT);

        JLabel subtitle = new JLabel("Sign in with your authorized account");
        subtitle.setFont(ThemeManager.FONT_BODY);
        subtitle.setForeground(ThemeManager.TEXT_SECONDARY);
        subtitle.setAlignmentX(Component.CENTER_ALIGNMENT);

        headerPanel.add(logoLbl);
        headerPanel.add(Box.createVerticalStrut(8));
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
        JLabel userLbl = ThemeManager.createFieldLabel("Username");
        formPanel.add(userLbl, gbc);

        gbc.gridy = 1;
        ThemeManager.styleTextField(usernameField);
        formPanel.add(usernameField, gbc);

        gbc.gridy = 2;
        JLabel passLbl = ThemeManager.createFieldLabel("Password");
        formPanel.add(passLbl, gbc);

        gbc.gridy = 3;
        ThemeManager.stylePasswordField(passwordField);
        passwordField.addActionListener(e -> handleLogin());
        formPanel.add(passwordField, gbc);

        gbc.gridy = 4;
        gbc.insets = new Insets(12, 4, 4, 4);
        statusBannerLabel = new JLabel(" ", SwingConstants.CENTER);
        statusBannerLabel.setFont(ThemeManager.FONT_SMALL);
        statusBannerLabel.setForeground(ThemeManager.WARNING);
        formPanel.add(statusBannerLabel, gbc);

        card.add(formPanel, BorderLayout.CENTER);

        // Action buttons
        JPanel buttonPanel = new JPanel(new FlowLayout(FlowLayout.CENTER, 10, 0));
        buttonPanel.setOpaque(false);

        loginButton = new JButton("Sign In");
        ThemeManager.stylePrimaryButton(loginButton);
        loginButton.addActionListener(e -> handleLogin());

        JButton clearButton = new JButton("Clear");
        ThemeManager.styleSecondaryButton(clearButton);
        clearButton.addActionListener(e -> clearFields());

        setupAdminButton = new JButton("Initial Admin Setup");
        ThemeManager.styleGhostButton(setupAdminButton);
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
        statusBannerLabel.setForeground(ThemeManager.DANGER);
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
            statusBannerLabel.setForeground(ThemeManager.WARNING);
            statusBannerLabel.setText("First-run setup required: create an initial administrator.");
        } else {
            statusBannerLabel.setForeground(ThemeManager.TEXT_SECONDARY);
            statusBannerLabel.setText("Ready for secure login");
        }
    }

    private void openFirstRunAdminSetupDialog() {
        if (authService.hasAnyAdmin()) {
            refreshFirstRunState();
            return;
        }

        JDialog dialog = new JDialog(this, "CyberShield — Initial Administrator Setup", true);
        ThemeManager.styleDialog(dialog);
        dialog.setSize(490, 510);
        dialog.setLocationRelativeTo(this);

        JPanel backdrop = ThemeManager.createBackdropPanel(new BorderLayout());
        backdrop.setBorder(BorderFactory.createEmptyBorder(16, 16, 16, 16));

        JPanel panel = ThemeManager.createGlassCard(ThemeManager.PRIMARY_GREEN, 14, new Insets(18, 20, 18, 20));
        panel.setLayout(new GridBagLayout());

        JTextField fullNameField = new JTextField(20);
        JTextField emailField = new JTextField(20);
        JTextField contactField = new JTextField(20);
        JTextField adminUserField = new JTextField(20);
        JTextField deptField = new JTextField("Security Operations", 20);
        JPasswordField passField = new JPasswordField(20);
        JPasswordField confirmField = new JPasswordField(20);

        ThemeManager.styleTextField(fullNameField);
        ThemeManager.styleTextField(emailField);
        ThemeManager.styleTextField(contactField);
        ThemeManager.styleTextField(adminUserField);
        ThemeManager.styleTextField(deptField);
        ThemeManager.stylePasswordField(passField);
        ThemeManager.stylePasswordField(confirmField);

        GridBagConstraints gbc = new GridBagConstraints();
        gbc.insets = new Insets(5, 6, 5, 6);
        gbc.fill = GridBagConstraints.HORIZONTAL;

        ThemeManager.addFormRow(panel, gbc, 0, "Full Name:", fullNameField);
        ThemeManager.addFormRow(panel, gbc, 1, "Email:", emailField);
        ThemeManager.addFormRow(panel, gbc, 2, "Contact Number:", contactField);
        ThemeManager.addFormRow(panel, gbc, 3, "Admin Username:", adminUserField);
        ThemeManager.addFormRow(panel, gbc, 4, "Department:", deptField);
        ThemeManager.addFormRow(panel, gbc, 5, "Password (min 8 chars):", passField);
        ThemeManager.addFormRow(panel, gbc, 6, "Confirm Password:", confirmField);

        JPanel btnRow = new JPanel(new FlowLayout(FlowLayout.RIGHT, 10, 0));
        btnRow.setOpaque(false);
        JButton createBtn = new JButton("Create Admin");
        ThemeManager.stylePrimaryButton(createBtn);
        JButton cancelBtn = new JButton("Cancel");
        ThemeManager.styleSecondaryButton(cancelBtn);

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

        backdrop.add(panel, BorderLayout.CENTER);
        dialog.setContentPane(backdrop);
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
