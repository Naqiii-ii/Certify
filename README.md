# CERTIFY

### Digital Certificate Authentication & Verification System

**A Secure Platform for Digital Certificate Issuance, Verification, Integrity Monitoring and Fraud Detection**

## About the Project

CERTIFY is a Python-based digital certificate authentication and verification system developed as an individual Information Security semester project by Naqeeb Ali.

The system allows authorized institutions to issue digital certificates and enables third parties to verify their authenticity, integrity and current status.

It combines cryptographic security mechanisms with certificate management, issuer authentication and suspicious-activity monitoring to help detect forged, modified or revoked certificates.

## Key Features

- **SHA-256 Hashing:** Detects unauthorized modifications to certificate data.
- **RSA Digital Signatures:** Verifies certificate authenticity and issuer identity.
- **AES-256-GCM Encryption:** Protects sensitive stored information.
- **QR Code Verification:** Provides convenient certificate lookup.
- **Email OTP Authentication:** Password login is followed by a one-time code sent to the verified email (hashed storage, 5-minute expiry, attempt limit, resend cooldown).
- **Role-Based Access Control:** Separates Admin, Issuer and Verifier permissions.
- **University Affiliation:** Certificate verification requires a server-verified student record at an approved university (see docs/STUDENT_RECORDS.md).
- **Certificate Revocation:** Tracks and identifies revoked certificates.
- **Merkle Tree:** Maintains integrity checkpoints for certificate records.
- **Rule-Based Fraud Detection:** Flags suspicious certificate conditions.
- **Security Audit Logs:** Records important system activities.

## Technology Stack

| Technology | Purpose |
|---|---|
| Python | Core development |
| SQLite | Database |
| SHA-256 | Data integrity |
| RSA | Digital signatures |
| AES-256-GCM | Data encryption |
| QR Code | Certificate lookup |
| OTP | Multi-factor authentication |
| Nmap | Network security inspection |
| Wireshark | Network traffic analysis |

## System Roles

1. **System Administrator:** Manages institutions, issuer accounts and administrative operations.
2. **Institution / Issuer:** Authenticates and issues digital certificates.
3. **Verifier:** Checks certificate authenticity, integrity and status.

## Verification Results

- Verified
- Invalid / Tampered
- Revoked
- Requires Review

## Project Architecture

The system follows a Python client-server architecture with a SQLite database.

Its major components include:

- Client Application
- Server and Authentication
- Cryptographic Security Engine
- Certificate Management Services
- Trust and Monitoring Engine
- Database Layer

## Project Development Phases

1. Requirements and Design
2. Core Development
3. Cryptographic Security
4. Trust and Monitoring
5. Security Testing
6. Network Demonstration
7. Final Validation

## Scope and Limitations

CERTIFY focuses on online certificate verification through its server. Offline verification, blockchain, AI-based fraud prediction and a full independent institutional PKI are outside the current project scope.

Fraud detection will use predefined rules rather than machine learning.

## Security Notice

This project is developed for educational purposes and controlled Information Security demonstrations. Security testing will be performed only in authorized environments.

## Project Author

**Naqeeb Ali**

Information Security — BSCS-25

---

**CERTIFY — Building Trust in Digital Certificates.**