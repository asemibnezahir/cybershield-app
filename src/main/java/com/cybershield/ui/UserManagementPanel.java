package com.cybershield.ui;

import com.cybershield.enums.UserRole;
import com.cybershield.model.Admin;
import com.cybershield.model.Reporter;
import com.cybershield.model.SecurityAnalyst;
import com.cybershield.model.SecurityStaff;
import com.cybershield.model.User;
import com.cybershield.service.UserService;
import java.awt.BorderLayout;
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

    private final UserService userService;
    private final JTable userTable;
    private final JTextField searchField;

    private final User currentUser;
    private final Runnable onDataChanged;

    private DefaultTableModel tableModel;
    private List<User> displayedUsers = new ArrayList<>();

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
        setBackground(LoginFrame.BG_PRIMARY);
        setBorder(BorderFactory.createEmptyBorder(18, 22, 18, 22));

        JPanel topPanel = new JPanel(new BorderLayout(0, 10));
        topPanel.setOpaque(false);

        JLabel title = new JLabel("User Management");
        title.setFont(LoginFrame.FONT_TITLE);
        title.setForeground(LoginFrame.TEXT_PRIMARY);
        topPanel.add(title, BorderLayout.NORTH);

        JPanel toolbar = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 4));
        toolbar.setBackground(LoginFrame.BG_SECONDARY);
        toolbar.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(LoginFrame.BORDER_COLOR),
                BorderFactory.createEmptyBorder(8, 10, 8, 10)));

        LoginFrame.styleTextField(searchField);
        searchField.addActionListener(e -> searchUser());

        JButton searchBtn = new JButton("Search");
        LoginFrame.stylePrimaryButton(searchBtn);
        searchBtn.addActionListener(e -> searchUser());

        JButton resetBtn = new JButton("Reset");
        LoginFrame.styleSecondaryButton(resetBtn);
        resetBtn.addActionListener(e -> {
            clearFields();
            loadUsers();
        });

        toolbar.add(LoginFrame.createFieldLabel("Search User:"));
        toolbar.add(searchField);
        toolbar.add(searchBtn);
        toolbar.add(resetBtn);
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
        LoginFrame.styleTable(userTable);

        add(LoginFrame.createDarkScrollPane(userTable), BorderLayout.CENTER);

        JPanel footer = new JPanel(new FlowLayout(FlowLayout.RIGHT, 10, 0));
        footer.setOpaque(false);

        JButton addBtn = new JButton("Add User");
        LoginFrame.stylePrimaryButton(addBtn);
        addBtn.addActionListener(e -> addUser());

        JButton editBtn = new JButton("Update User");
        LoginFrame.styleSecondaryButton(editBtn);
        editBtn.addActionListener(e -> updateUser());

        JButton toggleActiveBtn = new JButton("Activate / Deactivate");
        LoginFrame.styleAccentOutlineButton(toggleActiveBtn);
        toggleActiveBtn.addActionListener(e -> toggleSelectedUserActive());

        JButton deleteBtn = new JButton("Delete User");
        LoginFrame.styleDangerButton(deleteBtn);
        deleteBtn.addActionListener(e -> deleteUser());

        footer.add(addBtn);
        footer.add(editBtn);
        footer.add(toggleActiveBtn);
        footer.add(deleteBtn);
        add(footer, BorderLayout.SOUTH);

        if (currentUser != null) {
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
            JOptionPane.showMessageDialog(this, ex.getMessage(), "Access / Load Error", JOptionPane.ERROR_MESSAGE);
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
        dialog.setSize(470, 470);
        dialog.setLocationRelativeTo(this);

        JPanel panel = new JPanel(new GridBagLayout());
        panel.setBackground(LoginFrame.BG_SECONDARY);
        panel.setBorder(BorderFactory.createEmptyBorder(16, 18, 16, 18));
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

        LoginFrame.styleTextField(fullNameFld);
        LoginFrame.styleTextField(emailFld);
        LoginFrame.styleTextField(contactFld);
        LoginFrame.styleTextField(usernameFld);
        LoginFrame.styleComboBox(roleCombo);
        LoginFrame.styleTextField(affiliationFld);
        LoginFrame.styleTextField(staffIdFld);
        LoginFrame.stylePasswordField(passFld);

        LoginFrame.addFormRow(panel, gbc, 0, "Full Name *:", fullNameFld);
        LoginFrame.addFormRow(panel, gbc, 1, "Email *:", emailFld);
        LoginFrame.addFormRow(panel, gbc, 2, "Contact *:", contactFld);
        LoginFrame.addFormRow(panel, gbc, 3, "Username *:", usernameFld);
        LoginFrame.addFormRow(panel, gbc, 4, "Role *:", roleCombo);
        LoginFrame.addFormRow(panel, gbc, 5, "Department / Org *:", affiliationFld);
        LoginFrame.addFormRow(panel, gbc, 6, "Staff ID (Staff only):", staffIdFld);
        LoginFrame.addFormRow(panel, gbc, 7,
                isEdit ? "New Password (optional):" : "Password * (min 8):", passFld);

        JPanel btnRow = new JPanel(new FlowLayout(FlowLayout.RIGHT, 10, 0));
        btnRow.setOpaque(false);
        JButton cancelBtn = new JButton("Cancel");
        LoginFrame.styleSecondaryButton(cancelBtn);
        cancelBtn.addActionListener(e -> dialog.dispose());

        JButton saveBtn = new JButton(isEdit ? "Save Changes" : "Create User");
        LoginFrame.stylePrimaryButton(saveBtn);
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

        dialog.setContentPane(panel);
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
}
