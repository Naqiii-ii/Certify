> **Superseded.** This document describes the earlier Admin / Issuer / Verifier design. The current roles, workflows and database are described in [PLATFORM.md](PLATFORM.md).

# CERTIFY — System Workflow

## Project Author
**Naqeeb Ali**  
Information Security — BSCS-25

---

## 1. Overview

CERTIFY follows a secure client-server workflow for issuing, verifying, and revoking digital certificates. Each operation is protected through authentication, role-based access control, cryptographic verification, and security audit logging.

The system has three primary roles:

- **System Administrator:** Manages institutions, user accounts, and system-level operations.
- **Institution / Issuer:** Issues certificates and manages certificates belonging to its institution.
- **Verifier:** Checks certificate authenticity, integrity, and current status.

## 2. User Authentication Workflow

1. The user opens the CERTIFY client.
2. The user enters their username and password.
3. The server retrieves the user's account information.
4. The submitted password is checked against the stored password hash.
5. If the password is valid, the system requests OTP verification.
6. The user submits the OTP.
7. The server validates the OTP.
8. If both authentication steps succeed, the user is granted access according to their assigned role.
9. Failed authentication attempts are recorded in the audit log.

## 3. Certificate Issuance Workflow

Only an authenticated and authorized issuer can issue certificates.

1. The issuer logs in successfully.
2. The issuer enters the certificate information.
3. The system validates the submitted information.
4. The system generates a unique certificate ID.
5. Certificate data is converted into a consistent format (canonical format).
6. SHA-256 generates a hash of the certificate data.
7. The issuer's RSA private key creates a digital signature for the certificate hash.
8. AES-256-GCM encrypts the sensitive certificate information.
9. The encrypted data, hash, digital signature, issuer reference, and certificate metadata are stored in the SQLite database.
10. The system generates a QR code containing the certificate ID or verification reference.
11. The certificate hash is added to the Merkle Tree records.
12. An audit log records the issuance operation.

**Important Security Rules:**
- Private RSA keys must not be stored in the database.
- Sensitive certificate information must be encrypted.
- QR codes must not contain private or sensitive certificate information.
- AES-GCM nonce information must be stored with the encrypted data so it can be decrypted later.

## 4. Certificate Verification Workflow

A verifier can check a certificate using its QR code or certificate ID.

1. The verifier scans the QR code or enters the certificate ID.
2. The system retrieves the corresponding certificate record.
3. The system checks whether the certificate record exists.
4. The system decrypts the certificate data using AES-256-GCM.
5. The decrypted certificate data is converted into the same canonical format.
6. SHA-256 calculates a new hash.
7. The newly calculated hash is compared with the stored certificate hash.
8. The RSA digital signature is verified using the corresponding issuer's public key.
9. The system checks whether the issuer and signing key are valid.
10. The system checks the certificate's current status, including revocation.
11. Rule-based fraud detection checks for suspicious conditions.
12. The verification result is displayed to the verifier.
13. The verification attempt is recorded in the audit log.

### Possible Verification Results

| Result | Meaning |
|---|---|
| Verified | Integrity and signature checks pass, and the certificate is active. |
| Invalid / Tampered | Certificate data or its digital signature fails verification. |
| Revoked | The certificate has been officially revoked. |
| Requires Review | Suspicious conditions require further investigation. |
| Not Found | The certificate ID does not exist in the database. |

## 5. Certificate Revocation Workflow

Revocation prevents a previously issued certificate from being treated as valid.

1. An authorized issuer or administrator selects a certificate.
2. The system checks the user's role and permissions.
3. The user provides a revocation reason.
4. The system changes the certificate status to **Revoked**.
5. The system records the revocation date, responsible user, and reason.
6. An audit log records the revocation operation.
7. Future verification attempts return the Revoked status.

Revoked certificate records are retained for auditing rather than permanently deleted.

## 6. Merkle Tree Integrity Workflow

The Merkle Tree provides an additional integrity-checking mechanism for certificate records.

1. The system obtains the relevant certificate hashes.
2. Each certificate hash is treated as a leaf node.
3. The system combines pairs of hashes to calculate parent hashes.
4. This process continues until a single Merkle Root is generated.
5. The root hash and checkpoint information are stored.
6. During an integrity check, the system can rebuild the tree and compare the calculated root with the stored checkpoint.

A mismatch indicates that the certificate records may have changed since the checkpoint was created.

**Note:** Merkle checkpoints provide internal integrity monitoring. They are not an independently anchored or externally immutable record.

## 7. Rule-Based Fraud Detection Workflow

CERTIFY uses predefined security rules to identify suspicious certificate activity.

Examples include:

- Certificate ID does not exist.
- Certificate belongs to an unapproved institution.
- Digital signature verification fails.
- Certificate hash does not match the stored hash.
- Certificate has been revoked.
- Repeated suspicious verification requests are detected.

When a rule is triggered, the system generates a fraud alert and records relevant information for review.

Fraud detection is rule-based; it does not claim to use artificial intelligence or machine learning.

## 8. Security Audit Logging

The system records important security-related activities, including:

- Successful and failed login attempts.
- OTP authentication results.
- Certificate issuance.
- Certificate verification.
- Certificate revocation.
- Unauthorized access attempts.
- Role and permission violations.
- Fraud alerts and integrity-check failures.

Passwords, OTP values, private keys, and unencrypted sensitive certificate information must not be written to audit logs.

## 9. Overall System Flow

**Authentication → Role Authorization → Certificate Operation → Cryptographic Checks → Database Update → Audit Logging**

The verification process additionally checks certificate status and fraud indicators before presenting the final result.

---

**Project:** CERTIFY — Digital Certificate Authentication & Verification System  
**Project Author:** Naqeeb Ali