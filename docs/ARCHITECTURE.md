> **Superseded.** This document describes the earlier Admin / Issuer / Verifier design. The current roles, workflows and database are described in [PLATFORM.md](PLATFORM.md).

# CERTIFY — System Architecture

**Project:** Digital Certificate Authentication & Verification System  
**Author:** Naqeeb Ali  
**Language:** Python  
**Database:** SQLite  
**Architecture:** Client-Server

---

## 1. Architecture Overview

CERTIFY follows a modular client-server architecture. The client application communicates with the server, which handles authentication, certificate issuance, verification and security operations.

The server interacts with the SQLite database to store and retrieve certificate records, user accounts and audit information.

## 2. Main System Components

### 2.1 Client Application

Provides the interface through which users interact with CERTIFY.

Responsibilities:
- User login and authentication.
- Certificate issuance requests.
- QR-based certificate lookup.
- Certificate verification requests.
- Displaying verification reports.

### 2.2 Server

Acts as the central processing component.

Responsibilities:
- Handling client requests.
- Authenticating users.
- Enforcing role-based permissions.
- Processing certificate issuance.
- Coordinating verification operations.
- Managing certificate status.

### 2.3 Security Engine

Responsible for cryptographic operations.

| Component | Responsibility |
|---|---|
| SHA-256 | Generate certificate fingerprints |
| RSA | Sign and verify certificate data |
| AES-256-GCM | Encrypt and decrypt sensitive information |
| OTP | Provide second-step authentication |
| Password Hashing | Securely store account passwords |

### 2.4 Certificate Management

Handles the certificate lifecycle.

Responsibilities:
- Generate unique certificate IDs.
- Register new certificates.
- Generate QR codes.
- Retrieve certificate records.
- Revoke certificates.
- Check current certificate status.

### 2.5 Trust and Monitoring Engine

Provides additional integrity and security monitoring.

Components:
- Merkle Tree integrity checkpoints.
- Rule-based fraud detection.
- Security audit logging.
- Issuer authorization checks.

### 2.6 Database Layer

SQLite will maintain the system's persistent records.

It will store:
- User accounts and roles.
- Institution information.
- Certificate records.
- Certificate status.
- Issuer information.
- Audit events.
- Integrity checkpoint information.

---

## 3. System Roles

### System Administrator
- Register institutions.
- Approve issuer accounts.
- Manage system users.
- Perform authorized administrative operations.

### Institution / Issuer
- Authenticate using credentials and OTP.
- Create digital certificates.
- Submit certificate information for issuance.
- Perform authorized certificate management operations.

### Verifier
- Scan QR codes or enter certificate IDs.
- Request certificate verification.
- View authenticity and status reports.

---

## 4. Certificate Issuance Workflow

1. The issuer authenticates with the system.
2. The issuer submits certificate information.
3. The server generates a unique certificate ID.
4. SHA-256 calculates the certificate fingerprint.
5. RSA generates a digital signature.
6. AES-256-GCM encrypts sensitive information.
7. The system generates a QR code.
8. The certificate record is stored in SQLite.
9. The certificate hash is included in the Merkle Tree structure.
10. The issuance activity is recorded in the audit log.

## 5. Certificate Verification Workflow

1. The verifier scans the QR code or enters the certificate ID.
2. The client sends a verification request.
3. The server retrieves the registered certificate.
4. The server checks issuer authorization.
5. The certificate's SHA-256 hash is recalculated.
6. RSA signature verification is performed.
7. Certificate revocation status is checked.
8. Rule-based fraud detection evaluates suspicious conditions.
9. The server generates a verification report.

### Possible Verification Results

- Verified
- Invalid / Tampered
- Revoked
- Requires Review

---

## 6. Security Architecture

| Security Mechanism | Security Purpose |
|---|---|
| Password Hashing | Protect user credentials |
| OTP Authentication | Additional account protection |
| RBAC | Prevent unauthorized operations |
| SHA-256 | Detect certificate modifications |
| RSA Signatures | Verify authenticity |
| AES-256-GCM | Protect sensitive stored data |
| Merkle Tree | Maintain record integrity checkpoints |
| Audit Logs | Maintain activity traceability |
| Fraud Detection | Flag suspicious conditions |

---

## 7. Data Flow

The overall system follows this sequence:

**Client → Server → Authentication → Authorization → Security Engine → Database → Response to Client**

For certificate verification, the server retrieves the record and performs integrity, signature, issuer and status checks before returning the result.

---

## 8. Project Architecture Principles

- Modular development.
- Separation of responsibilities.
- Secure database operations.
- Cryptographic verification.
- Role-based permissions.
- Traceable security events.
- Controlled security testing.

---

## 9. Project Author

**Naqeeb Ali**

Information Security — BSCS-25

---

**CERTIFY — Building Trust in Digital Certificates.**
