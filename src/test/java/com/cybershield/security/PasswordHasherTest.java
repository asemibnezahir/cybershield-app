package com.cybershield.security;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class PasswordHasherTest {

    private PasswordHasher passwordHasher;

    @BeforeEach
    void setUp() {
        passwordHasher = new PasswordHasher();
    }

    @Test
    void hashAndVerifyValidPassword() {
        String raw = "S3cur3!Pass#2026";
        String hashed = passwordHasher.hashPassword(raw);

        assertNotNull(hashed);
        assertFalse(hashed.contains(raw));
        assertTrue(passwordHasher.verifyPassword(raw, hashed));
    }

    @Test
    void uniqueSaltProducesDistinctHashesForSamePassword() {
        String raw = "SameSecretPassword!";
        String hash1 = passwordHasher.hashPassword(raw);
        String hash2 = passwordHasher.hashPassword(raw);

        assertNotEquals(hash1, hash2);
        assertTrue(passwordHasher.verifyPassword(raw, hash1));
        assertTrue(passwordHasher.verifyPassword(raw, hash2));
    }

    @Test
    void wrongPasswordFailsVerification() {
        String hashed = passwordHasher.hashPassword("CorrectPassword123!");
        assertFalse(passwordHasher.verifyPassword("WrongPassword123!", hashed));
    }

    @Test
    void malformedOrNullInputsFailSafely() {
        String validHash = passwordHasher.hashPassword("ValidPassword123!");

        assertFalse(passwordHasher.verifyPassword(null, validHash));
        assertFalse(passwordHasher.verifyPassword("", validHash));
        assertFalse(passwordHasher.verifyPassword("ValidPassword123!", null));
        assertFalse(passwordHasher.verifyPassword("ValidPassword123!", ""));
        assertFalse(passwordHasher.verifyPassword("ValidPassword123!", "not-a-valid-hash"));
        assertFalse(passwordHasher.verifyPassword("ValidPassword123!", "abc:def"));
        assertFalse(passwordHasher.verifyPassword("ValidPassword123!", "###:$$$"));
    }

    @Test
    void nullOrEmptyPasswordRejectedOnHash() {
        IllegalArgumentException nullEx = assertThrows(IllegalArgumentException.class,
                () -> passwordHasher.hashPassword(null));
        assertEquals("Password cannot be null or empty.", nullEx.getMessage());

        IllegalArgumentException emptyEx = assertThrows(IllegalArgumentException.class,
                () -> passwordHasher.hashPassword(""));
        assertEquals("Password cannot be null or empty.", emptyEx.getMessage());
    }
}
