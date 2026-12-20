> **Superseded.** This document describes the earlier Admin / Issuer / Verifier design. The current roles, workflows and database are described in [PLATFORM.md](PLATFORM.md).

# CERTIFY — Database Design

**Project:** Digital Certificate Authentication & Verification System  
**Author:** Naqeeb Ali  
**Database:** SQLite  
**Database Approach:** Relational Database

---

## 1. Introduction

CERTIFY uses SQLite to maintain user accounts, institution records, digital certificates, issuer information and security audit records.

The database is designed to support secure certificate issuance, verification, revocation and integrity monitoring.

## 2. Database Tables

The system will use the following tables:

### 2.1 Institutions

Stores registered institution information.

| Field | Data Type | Description |
|---|---|---|
| institution_id | INTEGER | Primary Key |
| institution_name | TEXT | Institution name |
| registration_number | TEXT | Unique registration reference |
| status | TEXT | Approval status |
| created_at | TEXT | Registration timestamp |

### 2.2 Users

Stores system user accounts.

| Field | Data Type | Description |
|---|---|---|
| user_id | INTEGER | Primary Key |
| institution_id | INTEGER | Foreign Key |
| username | TEXT | Unique username |
| password_hash | TEXT | Hashed password |
| role | TEXT | Admin, Issuer or Verifier |
| otp_secret_enc | BLOB | Encrypted OTP secret, if applicable |
| is_active | INTEGER | Account status |
| created_at | TEXT | Account creation timestamp |

### 2.3 Issuer Keys

Stores public-key information associated with authorized issuers.

| Field | Data Type | Description |
|---|---|---|
| key_id | INTEGER | Primary Key |
| issuer_id | INTEGER | Foreign Key to Users |
| public_key | TEXT | RSA public key |
| key_status | TEXT | Active or inactive |
| created_at | TEXT | Key registration timestamp |

Private RSA keys will be kept separately and will not be stored in the database.

### 2.4 Certificates

Stores issued certificate records.

| Field | Data Type | Description |
|---|---|---|
| certificate_id | TEXT | Primary Key |
| institution_id | INTEGER | Foreign Key |
| issuer_id | INTEGER | Foreign Key |
| key_id | INTEGER | Foreign Key |
| encrypted_data | BLOB | AES-GCM encrypted certificate data |
| certificate_hash | TEXT | SHA-256 fingerprint |
| digital_signature | BLOB | RSA digital signature |
| status | TEXT | Valid or Revoked |
| issued_at | TEXT | Issuance timestamp |
| revoked_at | TEXT | Revocation timestamp |

Sensitive certificate information will be encrypted before database storage.

### 2.5 Audit Logs

Records important system activities.

| Field | Data Type | Description |
|---|---|---|
| log_id | INTEGER | Primary Key |
| user_id | INTEGER | Associated user |
| action | TEXT | Activity performed |
| details | TEXT | Activity description |
| timestamp | TEXT | Event timestamp |

### 2.6 Merkle Records

Maintains certificate hash records used for Merkle Tree construction.

| Field | Data Type | Description |
|---|---|---|
| record_id | INTEGER | Primary Key |
| certificate_id | TEXT | Certificate reference |
| leaf_hash | TEXT | Certificate leaf hash |
| created_at | TEXT | Record timestamp |

### 2.7 Merkle Checkpoints

Stores Merkle Tree root checkpoints.

| Field | Data Type | Description |
|---|---|---|
| checkpoint_id | INTEGER | Primary Key |
| root_hash | TEXT | Merkle root hash |
| created_at | TEXT | Checkpoint timestamp |
| record_count | INTEGER | Number of included records |

### 2.8 Fraud Alerts

Stores suspicious conditions identified by predefined rules.

| Field | Data Type | Description |
|---|---|---|
| alert_id | INTEGER | Primary Key |
| certificate_id | TEXT | Related certificate, if applicable |
| user_id | INTEGER | Related user, if applicable |
| alert_type | TEXT | Type of suspicious condition |
| description | TEXT | Reason for alert |
| status | TEXT | Open or reviewed |
| created_at | TEXT | Alert timestamp |

---

## 3. Table Relationships

The database follows these relationships:

1. One institution can have multiple users.
2. One institution can issue multiple certificates.
3. One issuer can issue multiple certificates.
4. One issuer can have multiple registered public-key records.
5. One certificate can have multiple audit events.
6. One certificate can have a Merkle record.
7. One certificate can have multiple fraud alerts.

## 4. Relationship Overview

```text
INSTITUTIONS
     |
     | 1 : Many
     |
    USERS
     |
     | 1 : Many
     |
 ISSUER_KEYS

INSTITUTIONS
     |
     | 1 : Many
     |
 CERTIFICATES
     |
     |------ AUDIT_LOGS
     |
     |------ MERKLE_RECORDS
     |
     |------ FRAUD_ALERTS

MERKLE_CHECKPOINTS
     |
     | Maintains integrity checkpoints
     |
 MERKLE_RECORDS
```

## 5. Database Security

The following security practices will be implemented:

- Passwords will be stored using secure password hashing.
- Sensitive certificate data will be encrypted using AES-256-GCM.
- RSA private keys will be stored separately from SQLite.
- Database queries will use parameterized statements.
- Foreign key constraints will maintain referential integrity.
- User permissions will be enforced through role-based access control.
- Important operations will be recorded in audit logs.

## 6. Important Database Rules

1. Every certificate must have a unique certificate ID.
2. Every certificate must reference an authorized issuer.
3. Only authorized accounts can issue certificates.
4. Revoked certificates cannot be treated as valid.
5. Certificate records must maintain their cryptographic information.
6. Audit records should preserve important security events.
7. Database relationships must be protected through foreign keys.

## 7. Database Technology

**SQLite** is selected because it is lightweight, reliable and suitable for a semester-level Python client-server application.

The database will be accessed through Python's built-in `sqlite3` module.

## 8. Project Author

**Naqeeb Ali**

Information Security — BSCS-25

---

**CERTIFY — Building Trust in Digital Certificates.**