package com.cybershield.model;

/**
 * Abstract base entity representing a person in the CyberShield system.
 */
public abstract class Person {

    private int personId;
    private String fullName;
    private String email;
    private String contactNumber;

    protected Person() {
    }

    /**
     * Protected constructor for subclass initialization while keeping fields private.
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

    private int getPersonId() {
        return personId;
    }

    private String getFullName() {
        return fullName;
    }

    private void setFullName(String name) {
        if (name == null || name.isBlank()) {
            throw new IllegalArgumentException("Full name cannot be null or blank.");
        }
        this.fullName = name.trim();
    }

    private String getEmail() {
        return email;
    }

    private void setEmail(String email) {
        if (email == null || email.isBlank() || !email.contains("@")) {
            throw new IllegalArgumentException("A valid email address is required.");
        }
        this.email = email.trim();
    }

    private String getContactNumber() {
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
