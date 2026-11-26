package com.cybershield.service;

import com.cybershield.dao.AuditLogDAO;
import com.cybershield.dao.DatabaseConnection;
import com.cybershield.dao.UserDAO;
import com.cybershield.enums.UserRole;
import com.cybershield.model.Reporter;
import com.cybershield.model.SecurityStaff;
import com.cybershield.model.User;
import com.cybershield.security.PasswordHasher;
import java.sql.Connection;
import java.time.LocalDateTime;
import java.util.Base64;
import java.util.List;
import java.util.Locale;

/**
 * Service handling ADMIN-enforced user management, account status, and PBKDF2 password creation.
 */
public class UserService {

    /**
     * Read-only user details projection excluding sensitive authentication fields.
     */
    public record UserDetailsView(
            int userId,
            String username,
            String fullName,
            String email,
            String contactNumber,
            UserRole role,
            boolean active,
            LocalDateTime createdAt,
            LocalDateTime lastLoginAt,
            String organizationOrDepartment) {
    }

    private static final int MIN_PASSWORD_LENGTH = 8;

    private final UserDAO userDAO;
    private final AuditService auditService;
    private final PasswordHasher passwordHasher;
    private final AuthService authService;

    public UserService() {
        Connection sharedConnection = new DatabaseConnection().getConnection();
        this.userDAO = new UserDAO(sharedConnection);
        this.passwordHasher = new PasswordHasher();
        this.auditService = new AuditService(new AuditLogDAO(sharedConnection));
        this.authService = null;
    }

    /**
     * Dependency-injection constructor sharing DAO, PasswordHasher, and AuditService.
     */
    public UserService(UserDAO userDAO, PasswordHasher passwordHasher, AuditService auditService) {
        this(userDAO, passwordHasher, auditService, null);
    }

    /**
     * Dependency-injection constructor including AuthService session lookup for UML single-arg calls.
     */
    public UserService(UserDAO userDAO, PasswordHasher passwordHasher, AuditService auditService,
                       AuthService authService) {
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
        this.authService = authService;
    }

    /**
     * UML-signature createUser enforcing active ADMIN session authorization.
     */
    public boolean createUser(User user) {
        return createUser(requireSessionUser(), user);
    }

    /**
     * RBAC-enforced user creation ensuring passwords are stored as PBKDF2 hashes.
     */
    public boolean createUser(User actingUser, User user) {
        requireAdmin(actingUser);
        if (!validateUser(user)) {
            throw new IllegalArgumentException("Invalid user data provided.");
        }
        ensureUniqueCredentials(user, 0);
        ensurePasswordHashed(user);
        boolean saved = persistNewUser(user);
        if (saved) {
            auditService.logAction(actingUser, "CREATE_USER",
                    "Created user '" + user.getUsername() + "' with role " + user.getRole());
        }
        return saved;
    }

    /**
     * RBAC-enforced user creation that hashes the supplied raw password before persistence.
     */
    public boolean createUser(User actingUser, User user, String rawPassword) {
        requireAdmin(actingUser);
        if (user == null) {
            throw new IllegalArgumentException("User cannot be null.");
        }
        validateRawPassword(rawPassword);
        user.changePassword(passwordHasher.hashPassword(rawPassword));
        if (!validateUser(user)) {
            throw new IllegalArgumentException("Invalid user data provided.");
        }
        ensureUniqueCredentials(user, 0);
        boolean saved = persistNewUser(user);
        if (saved) {
            auditService.logAction(actingUser, "CREATE_USER",
                    "Created user '" + user.getUsername() + "' with role " + user.getRole());
        }
        return saved;
    }

    /**
     * UML-signature updateUser enforcing active ADMIN session authorization.
     */
    public boolean updateUser(User user) {
        return updateUser(requireSessionUser(), user);
    }

    /**
     * RBAC-enforced user update preventing deactivation of the last active ADMIN.
     */
    public boolean updateUser(User actingUser, User user) {
        requireAdmin(actingUser);
        if (!validateUser(user) || user.getPersonId() <= 0) {
            throw new IllegalArgumentException("Valid persisted user data is required for update.");
        }
        User existing = userDAO.findUserById(user.getPersonId());
        if (existing == null) {
            throw new IllegalArgumentException("User ID " + user.getPersonId() + " does not exist.");
        }
        if (existing.hasRole(UserRole.ADMIN) && (!user.isActive() || !user.hasRole(UserRole.ADMIN))) {
            ensureNotLastActiveAdmin(existing.getPersonId());
        }
        ensureUniqueCredentials(user, user.getPersonId());
        ensurePasswordHashed(user);
        boolean updated = persistUpdatedUser(user);
        if (updated) {
            if (authService != null) {
                authService.refreshSessionUser(user);
            }
            auditService.logAction(actingUser, "UPDATE_USER",
                    "Updated user ID " + user.getPersonId() + " (" + user.getUsername() + ")");
        }
        return updated;
    }

    /**
     * RBAC-enforced user update with an optional new raw password hashed via PBKDF2.
     */
    public boolean updateUser(User actingUser, User user, String newRawPassword) {
        requireAdmin(actingUser);
        if (user == null || user.getPersonId() <= 0) {
            throw new IllegalArgumentException("Valid persisted user is required.");
        }
        if (newRawPassword != null && !newRawPassword.isEmpty()) {
            validateRawPassword(newRawPassword);
            user.changePassword(passwordHasher.hashPassword(newRawPassword));
        }
        return updateUser(actingUser, user);
    }

    /**
     * UML-signature deleteUser enforcing active ADMIN session authorization.
     */
    public boolean deleteUser(int userId) {
        return deleteUser(requireSessionUser(), userId);
    }

    /**
     * RBAC-enforced user deletion preventing self-deletion or deleting the last active ADMIN.
     */
    public boolean deleteUser(User actingUser, int userId) {
        requireAdmin(actingUser);
        if (userId <= 0) {
            throw new IllegalArgumentException("User ID must be positive.");
        }
        if (actingUser.getPersonId() == userId) {
            throw new IllegalStateException("Administrators cannot delete their own account.");
        }
        User target = userDAO.findUserById(userId);
        if (target == null) {
            return false;
        }
        if (target.hasRole(UserRole.ADMIN)) {
            ensureNotLastActiveAdmin(userId);
        }
        boolean deleted = userDAO.deleteUser(userId);
        if (deleted) {
            auditService.logAction(actingUser, "DELETE_USER",
                    "Deleted user ID " + userId + " (" + target.getUsername() + ")");
        }
        return deleted;
    }

    /**
     * UML-signature getUserById enforcing active session authorization (ADMIN or self).
     */
    public User getUserById(int userId) {
        return getUserById(requireSessionUser(), userId);
    }

    /**
     * RBAC-enforced user lookup allowing ADMIN or the user inspecting their own profile.
     */
    public User getUserById(User actingUser, int userId) {
        requireActiveUser(actingUser);
        if (userId <= 0) {
            throw new IllegalArgumentException("User ID must be positive.");
        }
        if (!actingUser.hasRole(UserRole.ADMIN) && actingUser.getPersonId() != userId) {
            throw new SecurityException("Unauthorized access to user profile ID " + userId);
        }
        return userDAO.findUserById(userId);
    }

    /**
     * Session-backed query returning read-only user details (ADMIN only).
     */
    public UserDetailsView getUserDetails(int userId) {
        return getUserDetails(requireSessionUser(), userId);
    }

    /**
     * Returns safe, read-only user details excluding passwordHash and auth secrets (ADMIN only).
     */
    public UserDetailsView getUserDetails(User actingUser, int userId) {
        requireAdmin(actingUser);
        if (userId <= 0) {
            throw new IllegalArgumentException("User ID must be positive.");
        }
        User user = userDAO.findUserById(userId);
        if (user == null) {
            throw new IllegalArgumentException("User ID " + userId + " does not exist.");
        }
        String affiliation = null;
        if (user instanceof SecurityStaff staff) {
            affiliation = staff.getDepartment();
        } else if (user instanceof Reporter reporter) {
            affiliation = reporter.getOrganizationName();
        }
        return new UserDetailsView(
                user.getPersonId(),
                orNA(user.getUsername()),
                orNA(user.getFullName()),
                orNA(user.getEmail()),
                orNA(user.getContactNumber()),
                user.getRole(),
                user.isActive(),
                user.getCreatedAt(),
                user.getLastLoginAt(),
                orNA(affiliation));
    }

    /**
     * UML-signature getAllUsers enforcing active ADMIN session authorization.
     */
    public List<User> getAllUsers() {
        return getAllUsers(requireSessionUser());
    }

    /**
     * RBAC-enforced query returning all users to an active ADMIN.
     */
    public List<User> getAllUsers(User actingUser) {
        requireAdmin(actingUser);
        return userDAO.findAllUsers();
    }

    /**
     * Searches users by username, full name, email, or role (ADMIN only).
     */
    public List<User> searchUsers(User actingUser, String keyword) {
        requireAdmin(actingUser);
        List<User> all = userDAO.findAllUsers();
        if (keyword == null || keyword.isBlank()) {
            return all;
        }
        String term = keyword.trim().toLowerCase(Locale.ROOT);
        return all.stream()
                .filter(u -> containsIgnoreCase(u.getUsername(), term)
                        || containsIgnoreCase(u.getFullName(), term)
                        || containsIgnoreCase(u.getEmail(), term)
                        || u.getRole().name().toLowerCase(Locale.ROOT).contains(term))
                .toList();
    }

    /**
     * Activates or deactivates a target user account (ADMIN only).
     */
    public boolean setUserActive(User actingUser, int targetUserId, boolean active) {
        requireAdmin(actingUser);
        if (targetUserId <= 0) {
            throw new IllegalArgumentException("Target user ID must be positive.");
        }
        if (!active && actingUser.getPersonId() == targetUserId) {
            throw new IllegalStateException("Administrators cannot deactivate their own account.");
        }
        User target = userDAO.findUserById(targetUserId);
        if (target == null) {
            throw new IllegalArgumentException("User ID " + targetUserId + " does not exist.");
        }
        if (!active && target.hasRole(UserRole.ADMIN)) {
            ensureNotLastActiveAdmin(targetUserId);
        }
        if (active) {
            target.activateAccount();
        } else {
            target.deactivateAccount();
        }
        boolean updated = userDAO.updateUser(target);
        if (updated) {
            auditService.logAction(actingUser, active ? "ACTIVATE_USER" : "DEACTIVATE_USER",
                    (active ? "Activated" : "Deactivated") + " user ID " + targetUserId);
        }
        return updated;
    }

    /**
     * Lists active security staff (SECURITY_ANALYST and ADMIN) for investigation assignment.
     */
    public List<User> getAssignableAnalysts(User actingUser) {
        requireActiveUser(actingUser);
        if (!actingUser.hasRole(UserRole.ADMIN) && !actingUser.hasRole(UserRole.SECURITY_ANALYST)) {
            throw new SecurityException("Only ADMIN or SECURITY_ANALYST may view analyst assignments.");
        }
        return userDAO.findAllUsers().stream()
                .filter(u -> u.isActive()
                        && (u.hasRole(UserRole.SECURITY_ANALYST) || u.hasRole(UserRole.ADMIN)))
                .toList();
    }

    private void ensureUniqueCredentials(User candidate, int excludedUserId) {
        String targetUsername = candidate.getUsername().trim();
        String targetEmail = candidate.getEmail().trim();
        for (User existing : userDAO.findAllUsers()) {
            if (existing.getPersonId() == excludedUserId) {
                continue;
            }
            if (existing.getUsername().equalsIgnoreCase(targetUsername)) {
                throw new IllegalArgumentException("Username '" + targetUsername + "' is already in use.");
            }
            if (existing.getEmail().equalsIgnoreCase(targetEmail)) {
                throw new IllegalArgumentException("Email '" + targetEmail + "' is already registered.");
            }
        }
    }

    private boolean persistNewUser(User user) {
        try {
            return userDAO.saveUser(user);
        } catch (IllegalStateException ex) {
            throw translateConstraintFailure(ex);
        }
    }

    private boolean persistUpdatedUser(User user) {
        try {
            return userDAO.updateUser(user);
        } catch (IllegalStateException ex) {
            throw translateConstraintFailure(ex);
        }
    }

    private static RuntimeException translateConstraintFailure(IllegalStateException ex) {
        String msg = ex.getMessage();
        if (msg != null && msg.contains("UNIQUE constraint failed")) {
            if (msg.contains("users.username")) {
                return new IllegalArgumentException("Username is already in use.", ex);
            }
            if (msg.contains("users.email")) {
                return new IllegalArgumentException("Email address is already registered.", ex);
            }
            if (msg.contains("users.staff_id")) {
                return new IllegalArgumentException("Staff ID is already assigned to another user.", ex);
            }
            return new IllegalArgumentException("User violates a uniqueness constraint.", ex);
        }
        return ex;
    }

    private boolean validateUser(User user) {
        return user != null
                && user.getFullName() != null && !user.getFullName().isBlank()
                && user.getEmail() != null && !user.getEmail().isBlank()
                && user.getContactNumber() != null && !user.getContactNumber().isBlank()
                && user.getUsername() != null && !user.getUsername().isBlank()
                && user.getPasswordHash() != null && !user.getPasswordHash().isBlank()
                && user.getRole() != null;
    }

    private void ensurePasswordHashed(User user) {
        String candidate = user.getPasswordHash();
        if (!isEncodedPbkdf2Hash(candidate)) {
            validateRawPassword(candidate);
            user.changePassword(passwordHasher.hashPassword(candidate));
        }
    }

    private static boolean isEncodedPbkdf2Hash(String value) {
        if (value == null || value.isBlank()) {
            return false;
        }
        String[] parts = value.split(":", -1);
        if (parts.length != 2) {
            return false;
        }
        try {
            byte[] salt = Base64.getDecoder().decode(parts[0]);
            byte[] hash = Base64.getDecoder().decode(parts[1]);
            return salt.length == 16 && hash.length == 32;
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    private static void validateRawPassword(String password) {
        if (password == null || password.length() < MIN_PASSWORD_LENGTH) {
            throw new IllegalArgumentException(
                    "Password must be at least " + MIN_PASSWORD_LENGTH + " characters long.");
        }
    }

    private void ensureNotLastActiveAdmin(int excludedUserId) {
        long remainingActiveAdmins = userDAO.findAllUsers().stream()
                .filter(u -> u.getPersonId() != excludedUserId
                        && u.hasRole(UserRole.ADMIN)
                        && u.isActive())
                .count();
        if (remainingActiveAdmins == 0) {
            throw new IllegalStateException("Cannot remove or deactivate the last active administrator.");
        }
    }

    private User requireSessionUser() {
        return authService != null ? authService.getCurrentUser() : null;
    }

    private static void requireActiveUser(User actingUser) {
        if (actingUser == null || !actingUser.isActive()) {
            throw new SecurityException("Active authenticated user required.");
        }
    }

    private static void requireAdmin(User actingUser) {
        requireActiveUser(actingUser);
        if (!actingUser.hasRole(UserRole.ADMIN)) {
            throw new SecurityException("Only ADMIN users may perform user management operations.");
        }
    }

    private static boolean containsIgnoreCase(String value, String term) {
        return value != null && value.toLowerCase(Locale.ROOT).contains(term);
    }

    private static String orNA(String value) {
        return (value == null || value.isBlank()) ? "N/A" : value.trim();
    }
}
