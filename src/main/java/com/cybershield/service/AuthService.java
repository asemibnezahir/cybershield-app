package com.cybershield.service;

import com.cybershield.dao.AuditLogDAO;
import com.cybershield.dao.DatabaseConnection;
import com.cybershield.dao.UserDAO;
import com.cybershield.enums.UserRole;
import com.cybershield.model.Admin;
import com.cybershield.model.User;
import com.cybershield.security.PasswordHasher;
import java.sql.Connection;
import java.time.LocalDateTime;

/**
 * Service handling authentication, session state, password changes, and first-run admin setup.
 */
public class AuthService {

    private static final int MIN_PASSWORD_LENGTH = 8;

    private final UserDAO userDAO;
    private final PasswordHasher passwordHasher;
    private final AuditService auditService;
    private User currentUser;

    public AuthService() {
        Connection sharedConnection = new DatabaseConnection().getConnection();
        this.userDAO = new UserDAO(sharedConnection);
        this.passwordHasher = new PasswordHasher();
        this.auditService = new AuditService(new AuditLogDAO(sharedConnection));
        this.auditService.attachAuthService(this);
    }

    /**
     * Dependency-injection constructor sharing DAO, PasswordHasher, and AuditService instances.
     */
    public AuthService(UserDAO userDAO, PasswordHasher passwordHasher, AuditService auditService) {
        if (userDAO == null) {
            throw new IllegalArgumentException("UserDAO cannot be null.");
        }
        if (passwordHasher == null) {
            throw new IllegalArgumentException("PasswordHasher cannot be null.");
        }
        if (auditService == null) {
            throw new IllegalArgumentException("AuditService cannot be null.");
        }
        this.userDAO = userDAO;
        this.passwordHasher = passwordHasher;
        this.auditService = auditService;
        this.auditService.attachAuthService(this);
    }

    /**
     * Authenticates a user by username and password, updating lastLoginAt and recording an audit log.
     */
    public User login(String username, String password) {
        if (username == null || username.isBlank()) {
            throw new IllegalArgumentException("Username cannot be null or blank.");
        }
        if (password == null || password.isEmpty()) {
            throw new IllegalArgumentException("Password cannot be null or empty.");
        }

        User user = userDAO.findUserByUsername(username.trim());
        if (user == null) {
            return null;
        }
        if (!user.isActive()) {
            auditService.logAction(user, "LOGIN_DENIED", "Inactive account login attempt: " + user.getUsername());
            throw new SecurityException("Account is deactivated. Contact an administrator.");
        }
        if (!passwordHasher.verifyPassword(password, user.getPasswordHash())) {
            auditService.logAction(user, "LOGIN_FAILED", "Invalid password for username: " + user.getUsername());
            return null;
        }

        user.recordLogin(LocalDateTime.now());
        userDAO.updateUser(user);
        this.currentUser = user;
        auditService.logAction(user, "LOGIN", "User logged in: " + user.getUsername());
        return user;
    }

    /**
     * Logs out the specified user and clears active session state.
     */
    public void logout(User user) {
        if (user != null) {
            auditService.logAction(user, "LOGOUT", "User logged out: " + user.getUsername());
            if (currentUser != null && currentUser.getPersonId() == user.getPersonId()) {
                this.currentUser = null;
            }
        } else {
            this.currentUser = null;
        }
    }

    /**
     * UML-signature password change enforcing authenticated session RBAC (self or ADMIN).
     */
    public boolean cngPass(int userId, String newPassword) {
        User acting = this.currentUser;
        if (acting == null || !acting.isActive()) {
            throw new SecurityException("Authenticated active user required to change password.");
        }
        if (!acting.hasRole(UserRole.ADMIN) && acting.getPersonId() != userId) {
            throw new SecurityException("Unauthorized password change attempt for user ID " + userId);
        }
        return updatePasswordInternal(acting, userId, newPassword);
    }

    /**
     * RBAC-enforced password change verifying oldPassword for self-service changes,
     * or allowing an active ADMIN to reset another user's password.
     */
    public boolean cngPass(User actingUser, int targetUserId, String oldPassword, String newPassword) {
        if (actingUser == null || !actingUser.isActive()) {
            throw new SecurityException("Active authenticated user required.");
        }
        boolean isSelf = actingUser.getPersonId() == targetUserId;
        boolean isAdmin = actingUser.hasRole(UserRole.ADMIN);
        if (!isSelf && !isAdmin) {
            throw new SecurityException("Only ADMIN or the account owner may change this password.");
        }

        User target = userDAO.findUserById(targetUserId);
        if (target == null) {
            throw new IllegalArgumentException("Target user ID " + targetUserId + " does not exist.");
        }

        if (isSelf && !isAdmin) {
            if (oldPassword == null || !passwordHasher.verifyPassword(oldPassword, target.getPasswordHash())) {
                auditService.logAction(actingUser, "CHANGE_PASSWORD_FAILED",
                        "Current password verification failed for user ID " + targetUserId);
                return false;
            }
        } else if (isSelf && oldPassword != null && !oldPassword.isEmpty()) {
            if (!passwordHasher.verifyPassword(oldPassword, target.getPasswordHash())) {
                auditService.logAction(actingUser, "CHANGE_PASSWORD_FAILED",
                        "Current password verification failed for admin ID " + targetUserId);
                return false;
            }
        }

        return updatePasswordInternal(actingUser, targetUserId, newPassword);
    }

    /**
     * Returns whether at least one ADMIN account exists in the database.
     */
    public boolean hasAnyAdmin() {
        return userDAO.findAllUsers().stream().anyMatch(u -> u.hasRole(UserRole.ADMIN));
    }

    /**
     * Safely provisions the first system administrator when zero admins exist.
     */
    public boolean registerInitialAdmin(Admin admin, String rawPassword) {
        if (hasAnyAdmin()) {
            throw new SecurityException("Initial administrator already exists.");
        }
        if (admin == null) {
            throw new IllegalArgumentException("Admin details cannot be null.");
        }
        validatePasswordStrength(rawPassword);

        String hash = passwordHasher.hashPassword(rawPassword);
        admin.changePassword(hash);
        boolean saved = userDAO.saveUser(admin);
        if (saved) {
            auditService.logAction(admin, "INITIAL_ADMIN_SETUP",
                    "Initial administrator created: " + admin.getUsername());
        }
        return saved;
    }

    /**
     * Returns the currently authenticated user for the active session, or null if logged out.
     */
    public User getCurrentUser() {
        return currentUser;
    }

    /**
     * Refreshes the in-memory session user if the given updated user matches the active session.
     */
    public void refreshSessionUser(User updatedUser) {
        if (updatedUser != null && currentUser != null && currentUser.getPersonId() == updatedUser.getPersonId()) {
            this.currentUser = updatedUser;
        }
    }

    private boolean vlidtCrdntls(String username, String password) {
        if (username == null || username.isBlank() || password == null || password.isEmpty()) {
            return false;
        }
        User user = userDAO.findUserByUsername(username.trim());
        return user != null && user.isActive() && passwordHasher.verifyPassword(password, user.getPasswordHash());
    }

    private boolean updatePasswordInternal(User actingUser, int targetUserId, String newPassword) {
        if (targetUserId <= 0) {
            throw new IllegalArgumentException("Target user ID must be positive.");
        }
        validatePasswordStrength(newPassword);

        User target = userDAO.findUserById(targetUserId);
        if (target == null) {
            throw new IllegalArgumentException("Target user ID " + targetUserId + " does not exist.");
        }
        String newHash = passwordHasher.hashPassword(newPassword);
        target.changePassword(newHash);
        boolean updated = userDAO.updateUser(target);
        if (updated) {
            if (currentUser != null && currentUser.getPersonId() == targetUserId) {
                this.currentUser = target;
            }
            auditService.logAction(actingUser, "CHANGE_PASSWORD",
                    "Updated password for user ID " + targetUserId);
        }
        return updated;
    }

    private static void validatePasswordStrength(String password) {
        if (password == null || password.length() < MIN_PASSWORD_LENGTH) {
            throw new IllegalArgumentException(
                    "Password must be at least " + MIN_PASSWORD_LENGTH + " characters long.");
        }
    }
}
