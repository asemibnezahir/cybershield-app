package com.cybershield.security;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.security.spec.InvalidKeySpecException;
import java.util.Base64;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;

/**
 * Provides PBKDF2WithHmacSHA256 password hashing and constant-time verification.
 */
public class PasswordHasher {

    private static final String ALGORITHM = "PBKDF2WithHmacSHA256";
    private static final int ITERATIONS = 120_000;
    private static final int SALT_LENGTH = 16;
    private static final int KEY_LENGTH = 256;
    private static final String DELIMITER = ":";

    private final SecureRandom random;

    public PasswordHasher() {
        this.random = new SecureRandom();
    }

    /**
     * Hashes a raw password using a unique random salt and PBKDF2WithHmacSHA256.
     */
    public String hashPassword(String password) {
        if (password == null || password.isEmpty()) {
            throw new IllegalArgumentException("Password cannot be null or empty.");
        }
        byte[] salt = generateSalt();
        byte[] hash = deriveHash(password, salt);
        return encodeHash(salt, hash);
    }

    /**
     * Verifies a candidate password against a stored encoded hash using constant-time comparison.
     */
    public boolean verifyPassword(String password, String storedHash) {
        if (password == null || password.isEmpty() || storedHash == null || storedHash.isBlank()) {
            return false;
        }
        byte[][] decoded = decodeHash(storedHash);
        if (decoded == null) {
            return false;
        }
        byte[] salt = decoded[0];
        byte[] expectedHash = decoded[1];
        byte[] actualHash = deriveHash(password, salt);
        return MessageDigest.isEqual(expectedHash, actualHash);
    }

    private byte[] generateSalt() {
        byte[] salt = new byte[SALT_LENGTH];
        random.nextBytes(salt);
        return salt;
    }

    private byte[] deriveHash(String password, byte[] salt) {
        char[] passwordChars = password.toCharArray();
        PBEKeySpec spec = new PBEKeySpec(passwordChars, salt, ITERATIONS, KEY_LENGTH);
        try {
            SecretKeyFactory factory = SecretKeyFactory.getInstance(ALGORITHM);
            return factory.generateSecret(spec).getEncoded();
        } catch (NoSuchAlgorithmException | InvalidKeySpecException e) {
            throw new IllegalStateException("Failed to derive PBKDF2 password hash.", e);
        } finally {
            spec.clearPassword();
            java.util.Arrays.fill(passwordChars, '\0');
        }
    }

    private String encodeHash(byte[] salt, byte[] hash) {
        Base64.Encoder encoder = Base64.getEncoder();
        return encoder.encodeToString(salt)
                + DELIMITER
                + encoder.encodeToString(hash);
    }

    private byte[][] decodeHash(String storedHash) {
        String[] parts = storedHash.split(DELIMITER, -1);
        if (parts.length != 2 || parts[0].isEmpty() || parts[1].isEmpty()) {
            return null;
        }
        try {
            Base64.Decoder decoder = Base64.getDecoder();
            byte[] salt = decoder.decode(parts[0]);
            byte[] hash = decoder.decode(parts[1]);
            if (salt.length != SALT_LENGTH || hash.length != (KEY_LENGTH / 8)) {
                return null;
            }
            return new byte[][] { salt, hash };
        } catch (IllegalArgumentException e) {
            return null;
        }
    }
}
