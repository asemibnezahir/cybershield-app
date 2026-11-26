package com.cybershield.ui;

import com.cybershield.enums.UserRole;
import com.cybershield.model.Admin;
import com.cybershield.model.Reporter;
import com.cybershield.model.SecurityAnalyst;
import com.cybershield.model.SecurityStaff;
import com.cybershield.model.User;
import com.cybershield.service.UserService;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Dialog;
import java.awt.FlowLayout;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import javax.swing.BorderFactory;
import javax.swing.Box;
import javax.swing.BoxLayout;
import javax.swing.JButton;
import javax.swing.JComboBox;
import javax.swing.JDialog;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JPasswordField;
import javax.swing.JTable;
import javax.swing.JTextField;
import javax.swing.ListSelectionModel;
import javax.swing.SwingUtilities;
import javax.swing.table.DefaultTableModel;

/**
 * Swing panel for ADMIN-only user lifecycle management (create, update, status toggle, delete, search).
 */
public class UserManagementPanel extends JPanel {

    private static final DateTimeFormatter TIME_FMT = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm");
    private static final DateTimeFormatter DETAILS_TIME_FMT = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");

    private final UserService userService;
    private final JTable userTable;
    private final JTextField searchField;

    private final User currentUser;
    private final Runnable onDataChanged;

    private DefaultTableModel tableModel;
    private JButton userDetailsButton;
    private List<User> displayedUsers = new ArrayList<>();
    private boolean dialogsEnabled = true;
    private String lastValidationMessage = "";

    /**
     * Parameterless constructor preserving UML signature.
     */
    public UserManagementPanel() {
        this(new UserService(), null, null);
    }

    /**
     * Dependency-injection constructor wired from DashboardFrame.
     */
    public UserManagementPanel(UserService userService, User currentUser, Runnable onDataChanged) {
        if (userService == null) {
            throw new IllegalArgumentException("UserService cannot be null.");
        }
        this.userService = userService;
        this.currentUser = currentUser;
        this.onDataChanged = onDataChanged;
        this.userTable = new JTable();
        this.searchField = new JTextField(20);
        initializeUI();
    }

    /**
     * Builds the user table, search bar, and CRUD action buttons.
     */
    public void initializeUI() {
        setLayout(new BorderLayout(0, 14));
        setBackground(ThemeManager.BACKGROUND);
        setBorder(BorderFactory.createEmptyBorder(18, 22, 18, 22));

        JPanel topPanel = new JPanel(new BorderLayout(0, 10));
        topPanel.setOpaque(false);

        JPanel hdrGroup = new JPanel(new BorderLayout(0, 4));
        hdrGroup.setOpaque(false);
        JLabel title = new JLabel("User Management");
        ThemeManager.styleTitleLabel(title);
        JLabel subtitle = new JLabel(
                "Administrator control plane for user provisioning, profile updates, inspection, and status control.");
        ThemeManager.styleSubtitleLabel(subtitle);
        hdrGroup.add(title, BorderLayout.NORTH);
        hdrGroup.add(subtitle, BorderLayout.SOUTH);
        topPanel.add(hdrGroup, BorderLayout.NORTH);

        JPanel toolbar = ThemeManager.createToolbarPanel();
        toolbar.setLayout(new GridBagLayout());
        toolbar.setBorder(BorderFactory.createEmptyBorder(8, 10, 8, 10));

        ThemeManager.styleTextField(searchField);
        searchField.setColumns(16);
        searchField.addActionListener(e -> searchUser());

        JButton searchBtn = new JButton("Search");
        ThemeManager.stylePrimaryButton(searchBtn);
        ThemeManager.compactToolbarButton(searchBtn);
        searchBtn.addActionListener(e -> searchUser());

        JButton resetBtn = new JButton("Reset");
        ThemeManager.styleSecondaryButton(resetBtn);
        ThemeManager.compactToolbarButton(resetBtn);
        resetBtn.addActionListener(e -> {
            clearFields();
            loadUsers();
        });

        GridBagConstraints barGbc = new GridBagConstraints();
        barGbc.gridy = 0;
        barGbc.anchor = GridBagConstraints.CENTER;

        barGbc.gridx = 0;
        barGbc.weightx = 0.0;
        barGbc.insets = new Insets(0, 0, 0, 8);
        toolbar.add(ThemeManager.createFieldLabel("Search User:"), barGbc);

        barGbc.gridx = 1;
        barGbc.fill = GridBagConstraints.HORIZONTAL;
        barGbc.weightx = 1.0;
        barGbc.insets = new Insets(0, 0, 0, 8);
        toolbar.add(searchField, barGbc);

        barGbc.gridx = 2;
        barGbc.fill = GridBagConstraints.NONE;
        barGbc.weightx = 0.0;
        barGbc.insets = new Insets(0, 0, 0, 6);
        toolbar.add(searchBtn, barGbc);

        barGbc.gridx = 3;
        barGbc.insets = new Insets(0, 0, 0, 0);
        toolbar.add(resetBtn, barGbc);

        topPanel.add(toolbar, BorderLayout.SOUTH);
        add(topPanel, BorderLayout.NORTH);

        tableModel = new DefaultTableModel(
                new Object[] { "ID", "Username", "Full Name", "Email", "Contact", "Role", "Status", "Dept / Org", "Last Login" },
                0) {
            @Override
            public boolean isCellEditable(int row, int column) {
                return false;
            }
        };
        userTable.setModel(tableModel);
        userTable.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        ThemeManager.styleTable(userTable);

        add(ThemeManager.createDarkScrollPane(userTable), BorderLayout.CENTER);

        JPanel footer = new JPanel(new FlowLayout(FlowLayout.RIGHT, 10, 0));
        footer.setOpaque(false);

        JButton addBtn = new JButton("Add User");
        ThemeManager.stylePrimaryButton(addBtn);
        addBtn.addActionListener(e -> addUser());

        JButton editBtn = new JButton("Update User");
        ThemeManager.styleSecondaryButton(editBtn);
        editBtn.addActionListener(e -> updateUser());

        userDetailsButton = new JButton("User Details");
        ThemeManager.styleGhostButton(userDetailsButton);
        userDetailsButton.setVisible(currentUser != null && currentUser.hasRole(UserRole.ADMIN));
        userDetailsButton.addActionListener(e -> viewUserDetails());

        JButton toggleActiveBtn = new JButton("Activate / Deactivate");
        ThemeManager.styleSecondaryButton(toggleActiveBtn);
        toggleActiveBtn.addActionListener(e -> toggleSelectedUserActive());

        JButton deleteBtn = new JButton("Delete User");
        ThemeManager.styleDangerButton(deleteBtn);
        deleteBtn.addActionListener(e -> deleteUser());

        footer.add(addBtn);
        footer.add(editBtn);
        footer.add(userDetailsButton);
        footer.add(toggleActiveBtn);
        footer.add(deleteBtn);
        add(footer, BorderLayout.SOUTH);

        if (currentUser != null && currentUser.hasRole(UserRole.ADMIN)) {
            loadUsers();
        }
    }

    /**
     * Loads all users via UserService (ADMIN RBAC enforced) and refreshes the table.
     */
    public void loadUsers() {
        try {
            displayedUsers = (currentUser != null)
                    ? userService.getAllUsers(currentUser)
                    : userService.getAllUsers();
            refreshTable();
        } catch (RuntimeException ex) {
            lastValidationMessage = ex.getMessage() != null ? ex.getMessage() : "Access / Load Error";
            if (dialogsEnabled) {
                JOptionPane.showMessageDialog(this, lastValidationMessage,
                        "Access / Load Error", JOptionPane.ERROR_MESSAGE);
            }
        }
    }

    /**
     * Opens a dialog to create a new Admin, SecurityAnalyst, or Reporter account.
     */
    public void addUser() {
        openUserDialog(null);
    }

    /**
     * Opens a dialog to update the selected user's profile, role details, or password.
     */
    public void updateUser() {
        User selected = getSelectedUser();
        if (selected == null) {
            JOptionPane.showMessageDialog(this, "Select a user row to update.", "No Selection",
                    JOptionPane.INFORMATION_MESSAGE);
            return;
        }
        openUserDialog(selected);
    }

    /**
     * Opens a read-only modal dialog displaying comprehensive ADMIN-only details for the selected user.
     */
    public void viewUserDetails() {
        JDialog dialog = createUserDetailsDialogInternal();
        if (dialog != null && dialogsEnabled) {
            dialog.setVisible(true);
        }
    }

    private JDialog createUserDetailsDialogInternal() {
        lastValidationMessage = "";
        User selected = getSelectedUser();
        if (selected == null) {
            lastValidationMessage = "Please select a user row first to view details.";
            if (dialogsEnabled) {
                JOptionPane.showMessageDialog(this, lastValidationMessage, "No User Selected",
                        JOptionPane.WARNING_MESSAGE);
            }
            return null;
        }
        try {
            UserService.UserDetailsView details = (currentUser != null)
                    ? userService.getUserDetails(currentUser, selected.getPersonId())
                    : userService.getUserDetails(selected.getPersonId());
            return buildUserDetailsDialog(details);
        } catch (RuntimeException ex) {
            lastValidationMessage = ex.getMessage() != null ? ex.getMessage() : "Unable to load user details.";
            if (dialogsEnabled) {
                JOptionPane.showMessageDialog(this, lastValidationMessage, "Access / Details Error",
                        JOptionPane.ERROR_MESSAGE);
            }
            return null;
        }
    }

    private JDialog buildUserDetailsDialog(UserService.UserDetailsView details) {
        JDialog dialog = new JDialog(SwingUtilities.getWindowAncestor(this),
                "User Details — " + details.username(), Dialog.ModalityType.APPLICATION_MODAL);
        ThemeManager.styleDialog(dialog);
        dialog.setSize(520, 565);
        dialog.setMinimumSize(new java.awt.Dimension(480, 525));
        dialog.setLocationRelativeTo(this);

        JPanel root = ThemeManager.createBackdropPanel(new BorderLayout(0, 14));
        root.setBorder(BorderFactory.createEmptyBorder(18, 20, 18, 20));

        // Header summary
        JPanel headerPanel = new JPanel(new BorderLayout(0, 4));
        headerPanel.setOpaque(false);
        JLabel titleLbl = new JLabel(displayOrNA(details.fullName()));
        ThemeManager.styleTitleLabel(titleLbl);
        String roleText = details.role() != null ? details.role().name() : "N/A";
        JLabel subLbl = new JLabel("@" + displayOrNA(details.username()) + "  •  " + roleText);
        subLbl.setFont(ThemeManager.FONT_BOLD);
        subLbl.setForeground(ThemeManager.PRIMARY_GREEN);
        headerPanel.add(titleLbl, BorderLayout.NORTH);
        headerPanel.add(subLbl, BorderLayout.SOUTH);
        root.add(headerPanel, BorderLayout.NORTH);

        // Read-only sections
        JPanel sections = new JPanel();
        sections.setOpaque(false);
        sections.setLayout(new BoxLayout(sections, BoxLayout.Y_AXIS));

        JPanel basicCard = createDetailsSectionCard("Basic Information", new String[][] {
                { "User ID:", String.valueOf(details.userId()) },
                { "Username:", displayOrNA(details.username()) },
                { "Full Name:", displayOrNA(details.fullName()) },
                { "Email Address:", displayOrNA(details.email()) },
                { "Contact Number:", displayOrNA(details.contactNumber()) }
        }, null);
        sections.add(basicCard);
        sections.add(Box.createVerticalStrut(10));

        String createdStr = details.createdAt() != null ? details.createdAt().format(DETAILS_TIME_FMT) : "N/A";
        String lastLoginStr = details.lastLoginAt() != null ? details.lastLoginAt().format(DETAILS_TIME_FMT) : "N/A";
        Color statusColor = details.active() ? ThemeManager.PRIMARY_GREEN : ThemeManager.DANGER;
        JPanel accountCard = createDetailsSectionCard("Account Information", new String[][] {
                { "User Role:", roleText },
                { "Account Status:", details.active() ? "Active" : "Inactive" },
                { "Account Creation Date:", createdStr },
                { "Last Login Date & Time:", lastLoginStr }
        }, statusColor);
        sections.add(accountCard);
        sections.add(Box.createVerticalStrut(10));

        JPanel orgCard = createDetailsSectionCard("Organization Information", new String[][] {
                { "Department / Organization Name:", displayOrNA(details.organizationOrDepartment()) }
        }, null);
        sections.add(orgCard);

        root.add(sections, BorderLayout.CENTER);

        JPanel footer = new JPanel(new FlowLayout(FlowLayout.RIGHT, 0, 0));
        footer.setOpaque(false);
        JButton closeBtn = new JButton("Close");
        ThemeManager.styleSecondaryButton(closeBtn);
        closeBtn.addActionListener(e -> dialog.dispose());
        footer.add(closeBtn);
        root.add(footer, BorderLayout.SOUTH);

        dialog.setContentPane(root);
        return dialog;
    }

    private static JPanel createDetailsSectionCard(String sectionTitle, String[][] rows, Color highlightStatusColor) {
        JPanel card = ThemeManager.createGlassCard();
        card.setLayout(new GridBagLayout());
        card.setAlignmentX(LEFT_ALIGNMENT);

        GridBagConstraints gbc = new GridBagConstraints();
        gbc.gridx = 0;
        gbc.gridy = 0;
        gbc.gridwidth = 2;
        gbc.anchor = GridBagConstraints.WEST;
        gbc.fill = GridBagConstraints.HORIZONTAL;
        gbc.weightx = 1.0;
        gbc.insets = new Insets(0, 0, 8, 0);

        JLabel header = new JLabel(sectionTitle);
        ThemeManager.styleSectionHeader(header);
        card.add(header, gbc);

        gbc.gridwidth = 1;
        for (int i = 0; i < rows.length; i++) {
            gbc.gridy = i + 1;
            gbc.gridx = 0;
            gbc.weightx = 0.44;
            gbc.insets = new Insets(3, 0, 3, 12);
            JLabel keyLbl = ThemeManager.createFieldLabel(rows[i][0]);
            card.add(keyLbl, gbc);

            gbc.gridx = 1;
            gbc.weightx = 0.56;
            gbc.insets = new Insets(3, 0, 3, 0);
            JLabel valLbl = new JLabel(rows[i][1]);
            valLbl.setFont(ThemeManager.FONT_BODY);
            if (highlightStatusColor != null && "Account Status:".equals(rows[i][0])) {
                valLbl.setFont(ThemeManager.FONT_BOLD);
                valLbl.setForeground(highlightStatusColor);
            } else {
                valLbl.setForeground(ThemeManager.TEXT_PRIMARY);
            }
            card.add(valLbl, gbc);
        }
        return card;
    }

    private static String displayOrNA(String value) {
        return (value == null || value.isBlank()) ? "N/A" : value.trim();
    }

    /**
     * Deletes the selected user via UserService while protecting self/last-admin invariants.
     */
    public void deleteUser() {
        User selected = getSelectedUser();
        if (selected == null) {
            JOptionPane.showMessageDialog(this, "Select a user row to delete.", "No Selection",
                    JOptionPane.INFORMATION_MESSAGE);
            return;
        }
        int confirm = JOptionPane.showConfirmDialog(this,
                "Delete user '" + selected.getUsername() + "' (ID " + selected.getPersonId() + ")?",
                "Confirm Delete", JOptionPane.YES_NO_OPTION, JOptionPane.WARNING_MESSAGE);
        if (confirm != JOptionPane.YES_OPTION) {
            return;
        }
        try {
            boolean deleted = (currentUser != null)
                    ? userService.deleteUser(currentUser, selected.getPersonId())
                    : userService.deleteUser(selected.getPersonId());
            if (deleted) {
                loadUsers();
                notifyDataChanged();
            }
        } catch (RuntimeException ex) {
            JOptionPane.showMessageDialog(this, ex.getMessage(), "Delete User Error", JOptionPane.ERROR_MESSAGE);
        }
    }

    /**
     * Searches users by username, full name, email, or role.
     */
    public void searchUser() {
        if (currentUser == null) {
            return;
        }
        try {
            displayedUsers = userService.searchUsers(currentUser, searchField.getText());
            refreshTable();
        } catch (RuntimeException ex) {
            JOptionPane.showMessageDialog(this, ex.getMessage(), "Search Error", JOptionPane.ERROR_MESSAGE);
        }
    }

    private void clearFields() {
        searchField.setText("");
    }

    private void refreshTable() {
        tableModel.setRowCount(0);
        for (User u : displayedUsers) {
            String affiliation = "-";
            if (u instanceof SecurityStaff staff) {
                affiliation = staff.getDepartment();
            } else if (u instanceof Reporter reporter) {
                affiliation = reporter.getOrganizationName();
            }
            tableModel.addRow(new Object[] {
                    u.getPersonId(),
                    u.getUsername(),
                    u.getFullName(),
                    u.getEmail(),
                    u.getContactNumber(),
                    u.getRole(),
                    u.isActive() ? "Active" : "Inactive",
                    affiliation,
                    u.getLastLoginAt() != null ? u.getLastLoginAt().format(TIME_FMT) : "Never"
            });
        }
    }

    private void toggleSelectedUserActive() {
        User selected = getSelectedUser();
        if (selected == null) {
            JOptionPane.showMessageDialog(this, "Select a user row first.", "No Selection",
                    JOptionPane.INFORMATION_MESSAGE);
            return;
        }
        if (currentUser == null) {
            return;
        }
        try {
            boolean nextState = !selected.isActive();
            if (userService.setUserActive(currentUser, selected.getPersonId(), nextState)) {
                loadUsers();
                notifyDataChanged();
            }
        } catch (RuntimeException ex) {
            JOptionPane.showMessageDialog(this, ex.getMessage(), "Status Update Error", JOptionPane.ERROR_MESSAGE);
        }
    }

    private void openUserDialog(User existing) {
        boolean isEdit = existing != null;
        JDialog dialog = new JDialog(SwingUtilities.getWindowAncestor(this),
                isEdit ? "Update User — " + existing.getUsername() : "Create New User",
                java.awt.Dialog.ModalityType.APPLICATION_MODAL);
        ThemeManager.styleDialog(dialog);
        dialog.setSize(495, 505);
        dialog.setLocationRelativeTo(this);

        JPanel backdrop = ThemeManager.createBackdropPanel(new BorderLayout());
        backdrop.setBorder(BorderFactory.createEmptyBorder(14, 14, 14, 14));

        JPanel panel = ThemeManager.createGlassCard(ThemeManager.PRIMARY_GREEN, 14, new Insets(16, 18, 16, 18));
        panel.setLayout(new GridBagLayout());
        GridBagConstraints gbc = new GridBagConstraints();
        gbc.insets = new Insets(5, 6, 5, 6);
        gbc.fill = GridBagConstraints.HORIZONTAL;

        JTextField fullNameFld = new JTextField(isEdit ? existing.getFullName() : "", 20);
        JTextField emailFld = new JTextField(isEdit ? existing.getEmail() : "", 20);
        JTextField contactFld = new JTextField(isEdit ? existing.getContactNumber() : "", 20);
        JTextField usernameFld = new JTextField(isEdit ? existing.getUsername() : "", 20);
        JComboBox<UserRole> roleCombo = new JComboBox<>(UserRole.values());
        if (isEdit) {
            roleCombo.setSelectedItem(existing.getRole());
            roleCombo.setEnabled(false);
        }

        String defaultAffiliation = "";
        int defaultStaffId = 0;
        if (existing instanceof SecurityStaff staff) {
            defaultAffiliation = staff.getDepartment();
            defaultStaffId = staff.getStaffId();
        } else if (existing instanceof Reporter reporter) {
            defaultAffiliation = reporter.getOrganizationName();
        }
        JTextField affiliationFld = new JTextField(defaultAffiliation, 20);
        JTextField staffIdFld = new JTextField(defaultStaffId > 0 ? String.valueOf(defaultStaffId) : "", 20);
        JPasswordField passFld = new JPasswordField(20);

        ThemeManager.styleTextField(fullNameFld);
        ThemeManager.styleTextField(emailFld);
        ThemeManager.styleTextField(contactFld);
        ThemeManager.styleTextField(usernameFld);
        ThemeManager.styleComboBox(roleCombo);
        ThemeManager.styleTextField(affiliationFld);
        ThemeManager.styleTextField(staffIdFld);
        ThemeManager.stylePasswordField(passFld);

        ThemeManager.addFormRow(panel, gbc, 0, "Full Name *:", fullNameFld);
        ThemeManager.addFormRow(panel, gbc, 1, "Email *:", emailFld);
        ThemeManager.addFormRow(panel, gbc, 2, "Contact *:", contactFld);
        ThemeManager.addFormRow(panel, gbc, 3, "Username *:", usernameFld);
        ThemeManager.addFormRow(panel, gbc, 4, "Role *:", roleCombo);
        ThemeManager.addFormRow(panel, gbc, 5, "Department / Org *:", affiliationFld);
        ThemeManager.addFormRow(panel, gbc, 6, "Staff ID (Staff only):", staffIdFld);
        ThemeManager.addFormRow(panel, gbc, 7,
                isEdit ? "New Password (optional):" : "Password * (min 8):", passFld);

        JPanel btnRow = new JPanel(new FlowLayout(FlowLayout.RIGHT, 10, 0));
        btnRow.setOpaque(false);
        JButton cancelBtn = new JButton("Cancel");
        ThemeManager.styleSecondaryButton(cancelBtn);
        cancelBtn.addActionListener(e -> dialog.dispose());

        JButton saveBtn = new JButton(isEdit ? "Save Changes" : "Create User");
        ThemeManager.stylePrimaryButton(saveBtn);
        saveBtn.addActionListener(e -> {
            char[] pwChars = passFld.getPassword();
            try {
                String rawPass = new String(pwChars);
                UserRole role = (UserRole) roleCombo.getSelectedItem();
                int staffId = 0;
                String rawStaffId = staffIdFld.getText() != null ? staffIdFld.getText().trim() : "";
                if (!rawStaffId.isEmpty() && role != UserRole.REPORTER) {
                    if (!rawStaffId.matches("\\d+")) {
                        throw new IllegalArgumentException("Staff ID must be a positive whole number.");
                    }
                    staffId = Integer.parseInt(rawStaffId);
                    if (staffId <= 0) {
                        throw new IllegalArgumentException("Staff ID must be greater than zero.");
                    }
                }
                int id = isEdit ? existing.getPersonId() : 0;
                boolean active = !isEdit || existing.isActive();
                LocalDateTime createdAt = isEdit ? existing.getCreatedAt() : LocalDateTime.now();
                LocalDateTime lastLogin = isEdit ? existing.getLastLoginAt() : null;
                String hashPlaceholder = isEdit ? existing.getPasswordHash() : "pending-hash";

                User userObj = switch (role) {
                    case ADMIN -> new Admin(id, fullNameFld.getText(), emailFld.getText(),
                            contactFld.getText(), usernameFld.getText(), hashPlaceholder,
                            active, createdAt, lastLogin, staffId, affiliationFld.getText());
                    case SECURITY_ANALYST -> new SecurityAnalyst(id, fullNameFld.getText(), emailFld.getText(),
                            contactFld.getText(), usernameFld.getText(), hashPlaceholder,
                            active, createdAt, lastLogin, staffId, affiliationFld.getText());
                    case REPORTER -> new Reporter(id, fullNameFld.getText(), emailFld.getText(),
                            contactFld.getText(), usernameFld.getText(), hashPlaceholder,
                            active, createdAt, lastLogin, affiliationFld.getText());
                };

                boolean ok;
                if (isEdit) {
                    ok = (currentUser != null)
                            ? userService.updateUser(currentUser, userObj, rawPass)
                            : userService.updateUser(userObj);
                } else {
                    ok = (currentUser != null)
                            ? userService.createUser(currentUser, userObj, rawPass)
                            : userService.createUser(userObj);
                }
                if (ok) {
                    dialog.dispose();
                    loadUsers();
                    notifyDataChanged();
                }
            } catch (RuntimeException ex) {
                JOptionPane.showMessageDialog(dialog, ex.getMessage(), "User Error", JOptionPane.ERROR_MESSAGE);
            } finally {
                Arrays.fill(pwChars, '\0');
                passFld.setText("");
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

    private User getSelectedUser() {
        int row = userTable.getSelectedRow();
        if (row < 0 || row >= displayedUsers.size()) {
            return null;
        }
        return displayedUsers.get(row);
    }

    private void notifyDataChanged() {
        if (onDataChanged != null) {
            onDataChanged.run();
        }
    }

    // Package-private test helpers
    int getDisplayedRowCount() {
        return tableModel.getRowCount();
    }

    void setSearchText(String query) {
        searchField.setText(query);
    }

    boolean isUserDetailsButtonVisible() {
        return userDetailsButton != null && userDetailsButton.isVisible();
    }

    JTable getUserTable() {
        return userTable;
    }

    void setDialogsEnabled(boolean enabled) {
        this.dialogsEnabled = enabled;
    }

    String getLastValidationMessage() {
        return lastValidationMessage;
    }

    JDialog openUserDetailsDialogForTest() {
        return createUserDetailsDialogInternal();
    }
}
