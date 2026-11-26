# CyberShield — Smart Cyber Incident Management & Threat Analysis System

![Java](https://img.shields.io/badge/Java-21-orange?logo=openjdk&logoColor=white)
![Maven](https://img.shields.io/badge/Maven_Wrapper-3.9.9-blue?logo=apachemaven&logoColor=white)
![UI](https://img.shields.io/badge/UI-Java_Swing-2563EB)
![Database](https://img.shields.io/badge/Database-SQLite_3.46-0F172A?logo=sqlite&logoColor=white)
![Security](https://img.shields.io/badge/Auth-PBKDF2WithHmacSHA256-22C55E)
![Tests](https://img.shields.io/badge/JUnit_5-31_Tests_Passing-16A34A)

CyberShield is a Java 21 desktop application built with Java Swing and SQLite for reporting, scoring, investigating, and auditing cybersecurity incidents under strict Role-Based Access Control (RBAC). Designed around an authoritative 35-type UML class architecture (`CyberShield-UML.pdf`), the project enforces clean separation across `UI → Services → DAO → Database` layers with zero external web frameworks.

---

## Table of Contents

1. [Overview](#1-project-title--overview)
2. [Key Features](#2-key-features)
3. [Technology Stack](#3-technology-stack)
4. [Architecture Overview](#4-architecture-overview)
5. [Role-Based Access Control (RBAC)](#5-role-based-access-control)
6. [Supported Incident Types](#6-supported-incident-types)
7. [Risk Scoring System](#7-risk-scoring-system)
8. [Database Design Overview](#8-database-design-overview)
9. [Screenshots](#9-screenshots)
10. [Installation & Setup](#10-installation--setup)
11. [How to Run](#11-how-to-run)
12. [Testing & Verification](#12-testing--verification)
13. [Security Considerations](#13-security-considerations)
14. [Known Limitations](#14-known-limitations)
15. [Future Improvements](#15-future-improvements)

---

## 1. Project Title & Overview

**CyberShield: Smart Cyber Incident Management & Threat Analysis System** provides security operations teams and reporters with a unified desktop command center to:

- Securely authenticate users with salted `PBKDF2WithHmacSHA256` password hashes.
- Submit and classify phishing, malware, and unauthorized access incidents.
- Automatically calculate `0–100` threat risk scores and assign `LOW`, `MEDIUM`, `HIGH`, or `CRITICAL` severities.
- Track structured investigations (`OPEN → IN_PROGRESS → RESOLVED`) with findings, timestamped notes, and formatted threat analysis reports.
- Maintain a persistent, queryable SQLite audit trail of administrative and security actions.

---

## 2. Key Features

- **Safe First-Run Bootstrap**: Ships with zero hardcoded credentials or default admin accounts. On an empty database, `LoginFrame` guides the operator through creating the initial `ADMIN` account (with optional headless provisioning via `CYBERSHIELD_INIT_ADMIN_*` environment variables or `cybershield.init.admin.*` system properties).
- **Authentication & Session Management**: Login/logout with `JPasswordField`, active-account enforcement, `lastLoginAt` persistence, self-service password changes (`oldPassword` verified), and session invalidation checks.
- **Role-Based Access Control (RBAC)**: Enforced inside the Service layer (`AuthService`, `UserService`, `IncidentService`, `InvestigationService`, `DashboardService`, `AuditService`) — not merely hidden in the UI.
- **User Lifecycle Management (`ADMIN`)**: Create, update, search, activate/deactivate, and delete `ADMIN`, `SECURITY_ANALYST`, and `REPORTER` accounts while preventing self-deletion or removal of the last active administrator.
- **Incident Management & Ownership**: Submit all three concrete incident types, view full subtype details, search by keyword, filter cleanly across combined `Severity` and `IncidentStatus` controls, and restrict `REPORTER` visibility strictly to own submitted incidents.
- **Investigation Workflow**: Start investigations (atomically transitioning `OPEN → IN_PROGRESS`), add findings and chronological notes, complete investigations (atomically transitioning `IN_PROGRESS → RESOLVED`), and generate formatted incident & investigation reports.
- **Operations Dashboard**: Dark cybersecurity dashboard displaying total incidents, total users (staff only), status counts, severity breakdown, and quick navigation.
- **Security Audit Trail**: Records login attempts, password changes, user CRUD, incident submissions/updates, and investigation actions with search and action-type filtering.

---

## 3. Technology Stack

| Layer / Tool | Technology / Version | Purpose |
|---|---|---|
| Language | Java 21 (`maven.compiler.release=21`) | Core OOP implementation (`enums`, `switch` expressions, text blocks) |
| Build Tool | Apache Maven Wrapper `3.3.2` (Maven `3.9.9`) | Reproducible compilation and testing without global Maven |
| Desktop UI | Java Swing (`javax.swing`, `java.awt`) | Dark-themed multi-panel desktop GUI (`LoginFrame`, `DashboardFrame`, 5 panels) |
| Database | SQLite via `org.xerial:sqlite-jdbc` `3.46.1.3` | Embedded relational persistence with foreign keys and constraints |
| Cryptography | JDK `PBKDF2WithHmacSHA256` + `SecureRandom` | Salted password derivation and constant-time verification |
| Testing | JUnit 5 (`org.junit.jupiter:junit-jupiter` `5.11.3`) | Unit, DAO integration, RBAC, transaction rollback, and Swing UI tests |
| Maven Plugins | `maven-compiler-plugin` `3.13.0`, `maven-surefire-plugin` `3.5.2` | Java 21 compilation and JUnit Platform execution |

---

## 4. Architecture Overview

CyberShield strictly implements the **35 UML types** (32 classes + 3 enums) across **6 packages** defined in [CyberShield-UML.pdf](CyberShield-UML.pdf), following the layered architecture **`UI → Services → DAO → Database`**:

```text
┌─────────────────────────────────────────────────────────────┐
│  com.cybershield.ui (7 classes)                             │
│  LoginFrame (Startup Composition Root), DashboardFrame,     │
│  ReportIncidentPanel, IncidentManagementPanel,              │
│  InvestigationPanel, UserManagementPanel, AuditLogPanel     │
└───────────────┬───────────────────────────────┬─────────────┘
                │ feature panels & frames       │ startup wiring only
                │ call Services only            │ (controlled exception)
                ▼                               │
┌───────────────────────────────────────┐       │
│  com.cybershield.service (7 classes)  │       │
│  AuthService, UserService,            │       │
│  IncidentService, DashboardService,   │       │
│  InvestigationService, RiskAnalyzer,  │       │
│  AuditService                         │       │
└───────────────┬───────────────────────┘       │
                │ calls DAOs + Security         │
                ▼                               ▼
┌─────────────────────────────────────────────────────────────┐
│  com.cybershield.dao (5 classes)                            │
│  DatabaseConnection, UserDAO, IncidentDAO,                  │
│  InvestigationDAO, AuditLogDAO                              │
└──────────────────────────────┬──────────────────────────────┘
                               │ Parameterized JDBC
                               ▼
                        SQLite Database
```

**Controlled Startup Exception (`LoginFrame` Composition Root)**:
- To preserve the exact 35-type UML without introducing an unapproved `AppContext` or `Main` class, `LoginFrame()` acts as the application composition root: it imports `com.cybershield.dao.*` and `java.sql.Connection` solely to initialize a single shared `DatabaseConnection`, assemble the DAOs and Services, and wire `onLogout` / `onExit` lifecycle callbacks.
- `LoginFrame` never executes SQL queries or invokes DAO CRUD operations, and `DashboardFrame` plus all five feature panels have **zero** compile-time dependencies on `com.cybershield.dao` or `java.sql` (communicating strictly through the `Services` layer).

Supporting cross-cutting packages:
- **`com.cybershield.model` (12 classes)**:
  - User hierarchy: `Person` *(abstract)* → `User` *(abstract)* → `Reporter`, `SecurityStaff` *(abstract)* → `Admin`, `SecurityAnalyst`
  - Incident hierarchy: `Incident` *(abstract)* → `PhishingIncident`, `MalwareIncident`, `UnauthorizedAccessIncident`
  - Workflow & Audit: `Investigation`, `AuditLog`
- **`com.cybershield.enums` (3 enums)**: `UserRole`, `Severity`, `IncidentStatus`
- **`com.cybershield.security` (1 class)**: `PasswordHasher`

---

## 5. Role-Based Access Control

All permissions are enforced at the Service layer (unauthorized calls throw `SecurityException`) and reflected in `DashboardFrame` navigation:

| Capability | `ADMIN` | `SECURITY_ANALYST` | `REPORTER` |
|---|:---:|:---:|:---:|
| Login, Logout & Change Own Password | Yes | Yes | Yes |
| Report New Incidents (All 3 Subtypes) | Yes | Yes | Yes |
| View & Search Incidents | All | All | Own Only (`reported_by`) |
| Update Incident Details / Status | Yes | Yes | Denied |
| Start / Update / Complete Investigations | Yes *(assign any active staff)* | Yes *(self-assigned)* | Denied |
| Generate Incident & Investigation Reports | Yes | Yes | Denied |
| Dashboard Incident Metrics | All Incidents | All Incidents | Own Incidents Only |
| Dashboard Total User Count | Yes | Yes | Denied |
| User Management (CRUD / Activate / Search) | Yes | Denied | Denied |
| View & Search Security Audit Logs | Yes | Denied | Denied |

---

## 6. Supported Incident Types

All incident subtypes extend the abstract `Incident` class and override `getIncidentType()`:

| Incident Class | `getIncidentType()` | Subtype-Specific Attributes | Update Helper |
|---|---|---|---|
| `PhishingIncident` | `"PHISHING"` | `senderEmail`, `suspiciousUrl`, `emailSubject` | `updtPDtls(url, subject)` |
| `MalwareIncident` | `"MALWARE"` | `malwareName`, `malwareType`, `infectedFilePath` | `updtMDtls(type, filePath)` |
| `UnauthorizedAccessIncident` | `"UNAUTHORIZED_ACCESS"` | `accessType`, `targetResource`, `attemptedBy` | `updtAccessDtls(accessType, targetResource)` |

---

## 7. Risk Scoring System

`RiskAnalyzer` computes a deterministic `0–100` score on incident submission and update by summing three components:

1. **Threat Type (`analyzeThreatType`, up to `40` pts)**: Evaluates concrete subtype (`MalwareIncident`, `UnauthorizedAccessIncident`, `PhishingIncident`) and threat keywords (e.g., `ransomware`, `rootkit`, `trojan`, `root`, `ssh`, `rdp`, `http://`, `login`, `verify`).
2. **Asset & Description Impact (`analyzeImpact`, up to `35` pts)**: Evaluates affected asset criticality (e.g., `database`, `domain`, `controller`, `prod`, `server`, `gateway`, `finance`, `payroll`, `auth`, `firewall`) and impact keywords (`encrypt`, `exfiltrat`, `outage`, `compromis`, `data leak`, `credentials`, `privilege escalation`).
3. **Indicators (`analyzeIndicators`, up to `25` pts)**: Evaluates external vs. loopback `sourceAddress`, high-risk title keywords (`critical`, `urgent`, `ransom`, `breach`, `brute`, `exploit`), and presence of IOCs (`infectedFilePath`, `senderEmail`, `attemptedBy`).

The summed score is clamped to `0–100` and mapped automatically to `Severity`:

| Risk Score Range | `Severity` | UI Color Indicator |
|---|---|---|
| `0 – 24` | `LOW` | Green (`#22C55E`) |
| `25 – 49` | `MEDIUM` | Amber (`#F59E0B`) |
| `50 – 74` | `HIGH` | Orange (`#F97316`) |
| `75 – 100` | `CRITICAL` | Red (`#EF4444`) |

---

## 8. Database Design Overview

`DatabaseConnection` initializes SQLite (`jdbc:sqlite:cybershield.db` by default) inside a transaction with **`PRAGMA foreign_keys = ON`** and **`PRAGMA busy_timeout = 5000`**:

| Table | Primary Key | Key Columns & Constraints | Foreign Keys |
|---|---|---|---|
| `users` | `user_id` | `username` (`UNIQUE`), `email` (`UNIQUE`), `password_hash`, `role` (`CHECK`), `is_active` (`CHECK 0/1`), `staff_id` (`UNIQUE`), `department`, `organization_name` | — |
| `incidents` | `incident_id` | `incident_type` (`CHECK`), `title`, `description`, `status` (`CHECK`), `severity` (`CHECK`), `risk_score` (`CHECK 0..100`), `reported_by`, subtype columns | `reported_by → users(user_id) ON DELETE SET NULL` |
| `investigations` | `investigation_id` | `incident_id`, `analyst_id`, `findings`, `notes`, `started_at`, `completed_at` | `incident_id → incidents(incident_id) ON DELETE CASCADE`<br>`analyst_id → users(user_id) ON DELETE RESTRICT` |
| `audit_logs` | `log_id` | `user_id`, `action`, `details`, `timestamp` | `user_id → users(user_id) ON DELETE SET NULL` |

Indexes are created on `users(role)`, `incidents(status)`, `incidents(severity)`, `incidents(reported_by)`, `investigations(incident_id)`, `investigations(analyst_id)`, `audit_logs(user_id)`, and `audit_logs(action)`.

---

## 9. Screenshots

> Screenshots have not yet been captured for this repository. The following UI screens are pending capture:

| View | Status | Description |
|---|---|---|
| `LoginFrame` | Pending capture | Dark login screen and interactive **Initial Admin Setup** modal dialog |
| `DashboardFrame` | Pending capture | Role-aware sidebar navigation, KPI cards, and status/severity breakdown |
| `ReportIncidentPanel` | Pending capture | Dynamic subtype form (`Phishing`, `Malware`, `Unauthorized Access`) and risk score output |
| `IncidentManagementPanel` | Pending capture | Color-coded severity table, combined search/severity/status filters, and detail/update dialogs |
| `InvestigationPanel` | Pending capture | Investigation list, findings/notes editor, completion workflow, and analysis report viewer |
| `UserManagementPanel` & `AuditLogPanel` | Pending capture | Admin-only user CRUD dialogs and searchable audit log viewer |

---

## 10. Installation & Setup

### Prerequisites
- **Java Development Kit (JDK) 21** (or newer JDK supporting `--release 21`) on `PATH`.
- **Internet connection on first build** so the Maven Wrapper can download Apache Maven `3.9.9`, `sqlite-jdbc`, and JUnit 5 dependencies into `~/.m2`.

### Setup Steps

1. Clone the repository:
   ```bash
   git clone <your-repository-url>
   cd Cyber-Shield
   ```
2. Compile and download dependencies using the included Maven Wrapper:
   - **Windows (PowerShell / CMD)**:
     ```powershell
     .\mvnw.cmd clean test-compile
     ```
   - **Linux / macOS**:
     ```bash
     chmod +x mvnw
     ./mvnw clean test-compile
     ```

---

## 11. How to Run

1. Ensure `sqlite-jdbc` (`3.46.1.3`) is cached in your local `.m2` repository and compile the project (running `.\mvnw.cmd clean test` or `./mvnw clean test` once downloads all dependencies and verifies the build).
2. Launch `com.cybershield.ui.LoginFrame`:

- **Windows (PowerShell)**:
  ```powershell
  .\mvnw.cmd clean compile
  java -cp "target\classes;$env:USERPROFILE\.m2\repository\org\xerial\sqlite-jdbc\3.46.1.3\sqlite-jdbc-3.46.1.3.jar" com.cybershield.ui.LoginFrame
  ```

- **Linux / macOS**:
  ```bash
  ./mvnw clean compile
  java -cp "target/classes:$HOME/.m2/repository/org/xerial/sqlite-jdbc/3.46.1.3/sqlite-jdbc-3.46.1.3.jar" com.cybershield.ui.LoginFrame
  ```

### First-Run Administrator Provisioning
- **Interactive Setup (Recommended)**: Launch the application with no arguments and click **Initial Admin Setup** on `LoginFrame` to enter credentials securely through `JPasswordField` (never touching shell history or process arguments).
- **Headless / Automated Setup (Optional)**: `DatabaseConnection` supports non-interactive provisioning only when zero `ADMIN` accounts exist, reading environment variables (or matching `-Dcybershield.init.admin.*` system properties, which take precedence):
  - Required: `CYBERSHIELD_INIT_ADMIN_USERNAME` and `CYBERSHIELD_INIT_ADMIN_PASSWORD` (minimum 8 characters)
  - Optional: `CYBERSHIELD_INIT_ADMIN_FULLNAME`, `CYBERSHIELD_INIT_ADMIN_EMAIL`, `CYBERSHIELD_INIT_ADMIN_CONTACT`, `CYBERSHIELD_INIT_ADMIN_DEPARTMENT`
  - **Security Warning**: Prefer interactive setup or non-persisted environment variables (e.g., prompted into a process environment without writing to shell history) over passing `-Dcybershield.init.admin.password=...` on the command line, because JVM command-line arguments are exposed in **shell history** and **OS process inspection** (`ps`, Task Manager, `/proc/<pid>/cmdline`).
- **Custom Database Path (Optional)**: Pass JVM property `-Dcybershield.db.url=jdbc:sqlite:path/to/custom.db`.

---

## 12. Testing & Verification

Run the full Maven compilation and JUnit 5 suite:

- **Windows**:
  ```powershell
  .\mvnw.cmd clean compile
  .\mvnw.cmd clean test
  ```
- **Linux / macOS**:
  ```bash
  ./mvnw clean compile
  ./mvnw clean test
  ```

### Automated Test Coverage (31 JUnit 5 Tests Across 12 Suites)
- `PasswordHasherTest` (5): PBKDF2 hashing, unique salts, wrong password rejection, malformed hash safety, null/empty rejection.
- `DatabaseConnectionTest` (4): Schema initialization, `PRAGMA foreign_keys = ON`, `PRAGMA busy_timeout = 5000`, FK/CHECK rejections, bootstrap persistence, short bootstrap password rollback.
- `UserDAOTest` (2), `IncidentDAOTest` (2), `InvestigationDAOTest` (2), `AuditLogDAOTest` (2): Full CRUD, polymorphic `ResultSet` mapping, Option A `reported_by` linkage, FK cascades/restrictions, restart persistence.
- `DomainModelTest` (3): In-memory domain behavior (`Reporter`, `Admin`, `SecurityAnalyst`).
- `RiskAnalyzerTest` (2): `0–100` scoring across all 3 incident subtypes and severity threshold boundaries.
- `AuthAndUserServiceTest` (2): First-run admin setup, login/logout, `cngPass`, session refresh, RBAC denials, last-admin protection, duplicate username/email validation.
- `DashboardAndAuditServiceTest` (2): Empty DB stats, `REPORTER` restrictions, `AuditService` role checks & keyword search.
- `IncidentAndInvestigationServiceTest` (3): Ownership isolation, investigation workflow (`OPEN → IN_PROGRESS → RESOLVED`), `CLOSED` incident protections, atomic transaction rollbacks.
- `SwingUITest` (2): Login/logout lifecycle, role-based navigation, reporting all 3 incident types, combined UI filtering, investigation workflow, user search, audit filtering, DB restart persistence.

---

## 13. Security Considerations

- **Password Storage**: Uses `PBKDF2WithHmacSHA256` (`120,000` iterations, `16`-byte `SecureRandom` salt, `256`-bit derived key) encoded as `Base64(salt):Base64(hash)`, verified with `MessageDigest.isEqual(...)` constant-time comparison. Temporary `char[]` password arrays and `PBEKeySpec` buffers are cleared immediately after use.
- **No Hardcoded Credentials**: Zero default usernames or passwords exist in source code or SQL scripts. Interactive first-run setup avoids command-line secret exposure, while headless bootstrap supports environment variables (warning operators against passing passwords in `-D` CLI flags due to shell history and process-list visibility).
- **SQL Injection Prevention**: Every SQL query across all DAOs uses parameterized `PreparedStatement`s.
- **Service-Layer Authorization**: All privileged operations verify an active authenticated `User` and role inside the Service layer (`SecurityException` on violation).
- **UI Data Minimization**: Password hashes are never displayed in tables or forms; `JPasswordField` inputs are cleared immediately after authentication or user creation dialogs.

---

## 14. Known Limitations

1. **Synchronous Swing EDT Execution**: PBKDF2 hashing and SQLite queries execute synchronously on the Swing Event Dispatch Thread (fast for local SQLite datasets, without background `SwingWorker` complexity).
2. **Direct `java -cp` Launch**: `pom.xml` currently does not package a shaded/fat JAR or configure `exec-maven-plugin`, so launching runs `java -cp` against `target/classes` and the cached `sqlite-jdbc` JAR.
3. **Implicit Hash Parameters**: `PasswordHasher` stores `Base64(salt):Base64(hash)` without an embedded iteration-count field to remain compatible with the UML `decodeHash(String): byte[][]` signature.
4. **Composition Root Wiring**: `LoginFrame` imports DAO classes solely as the startup composition root to assemble the shared `DatabaseConnection` dependency graph (preserving the 35-type UML without an extra launcher class), while `DashboardFrame` and all five feature panels depend strictly on `Services`, `Model`, and `Enums`.

---

## 15. Future Improvements

- Add `maven-shade-plugin` or `exec-maven-plugin` in `pom.xml` for single-command launching (`mvn exec:java` or executable JAR).
- Capture real UI screenshots for the [Screenshots](#9-screenshots) section.
- Add `SwingWorker` background execution with loading indicators for large-scale audit/incident datasets.
- Add CSV/PDF export for incident analysis reports and audit logs.
- Add configurable password rotation policies and versioned PBKDF2 iteration metadata.
