package com.cybershield.model;

import java.util.regex.Pattern;

/**
 * Abstract base entity representing a person in the CyberShield system.
 */
public abstract class Person {

    private static final Pattern EMAIL_PATTERN = Pattern.compile("^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$");

    private int personId;
    private String fullName;
    private String email;
    private String contactNumber;

    protected Person() {
    }

    /**
     * Protected constructor for subclass and DAO hydration while keeping fields private.
     */
    protected Person(int personId, String fullName, String email, String contactNumber) {
        if (personId < 0) {
            throw new IllegalArgumentException("Person ID cannot be negative.");
        }
        this.personId = personId;
        setFullName(fullName);
        setEmail(email);
        setContactNumber(contactNumber);
    }

    public int getPersonId() {
        return personId;
    }

    /**
     * Assigns the database-generated ID once to an unpersisted person instance.
     */
    public void assignGeneratedId(int personId) {
        if (personId <= 0) {
            throw new IllegalArgumentException("Generated person ID must be positive.");
        }
        if (this.personId != 0 && this.personId != personId) {
            throw new IllegalStateException("Person ID is already assigned.");
        }
        this.personId = personId;
    }

    public String getFullName() {
        return fullName;
    }

    private void setFullName(String name) {
        if (name == null || name.isBlank()) {
            throw new IllegalArgumentException("Full name cannot be null or blank.");
        }
        this.fullName = name.trim();
    }

    public String getEmail() {
        return email;
    }

    private void setEmail(String email) {
        if (email == null || !EMAIL_PATTERN.matcher(email.trim()).matches()) {
            throw new IllegalArgumentException("A valid email address is required (e.g. user@domain.com).");
        }
        this.email = email.trim();
    }

    public String getContactNumber() {
        return contactNumber;
    }

    private void setContactNumber(String number) {
        if (number == null || number.isBlank()) {
            throw new IllegalArgumentException("Contact number cannot be null or blank.");
        }
        this.contactNumber = number.trim();
    }

    /**
     * Publicly updates the person's full name via validated setter logic.
     */
    public void updateName(String name) {
        setFullName(name);
    }
}
