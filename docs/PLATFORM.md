# CERTIFY Platform Guide

_Describes the implemented system on branch `feature/ceo-university-student-platform`. Older documents in this folder describe the earlier Admin/Issuer/Verifier design and are superseded where they differ._

## 1. Roles and permissions

| Action | CEO | University Admin | Student | Public |
|---|:--:|:--:|:--:|:--:|
| Approve/reject university applications | ✔ | | | |
| Suspend/reactivate/remove universities | ✔ | | | |
| Create/deactivate/reactivate/remove university admins | ✔ | only same university and only with `can_manage_admins` | | |
| Grant `can_manage_admins` | ✔ | | | |
| Manage students | all universities | own university | | |
| Approve/reject student registrations | | own | | |
| Issue certificates | | own approved students | | |
| Revoke certificates | any | own university | | |
| View audit logs | platform-wide | own university | | |
| Platform security settings | ✔ | | | |
| View/download certificate PDF | any | own university | own only | |
| Verify a certificate | ✔ | ✔ | ✔ | ✔ (no login) |

Roles are stored in the database and re-read on every request. The CEO is created only with `python -m certify.scripts.create_ceo`; there is no public path to become CEO, and admins cannot change their own role.

## 2. Workflows

**University application.** Representative submits the form (`/register/university`) → inactive `university_admin` account + `pending` university + application `awaiting_verification` are created in one transaction → email OTP to the official email → application `pending` → CEO approves or rejects (never automatic). Approval activates the university and the representative's account in **one transaction**; rejection emails the reason. Suspended/removed universities cannot register students or issue certificates, and their admins are locked out.

**Student.** The university admin adds the student to the roster (manually or CSV). The student registers (`/register/student`) with university, full name, roll number, email, username, password; these must match the roster row exactly (generic error otherwise, so the roster cannot be probed). Email OTP → `pending` → university admin approves/rejects. A roster row can be claimed once and the student cannot change university.

**Certificate.** Admin selects an approved, active student and enters degree/program (+ optional graduation year, grade) → long random ID `CERT-XXXXX-XXXXX-XXXXX-XXXXX` → ReportLab PDF with QR → SHA-256 of the final PDF → RSA-PSS signature with the university key (created automatically on first use) → PDF stored AES-GCM-encrypted, metadata encrypted, Merkle record + audit entry. Legacy `AB1234` certificates remain valid.

**Verification (public).** ID, QR (`/verify/<id>` or the 30-second dynamic QR) and/or PDF upload. Checks in order: record exists → university approved → not revoked → signature valid (retired keys still verify; revoked keys do not) → stored fingerprint intact → uploaded PDF hash equals stored fingerprint. Upload limits: `.pdf`, `%PDF-` header, 5 MB; the file is hashed in memory and never stored. 30 requests/minute/IP; history keeps only a keyed hash of the client address.

## 3. Architecture

`certify/server/` Flask routes (`auth_routes`, `registration_routes`, `ceo_routes`, `university_routes`, `certificate_routes`, `public_routes`, `security`) · `certify/services/` business logic (role checks live here, not only in routes) · `certify/security/` crypto helpers (hashing, RSA, AES-GCM, HKDF, ID generator) · `certify/database/` schema + migrations · `certify/scripts/` CLI (`migrate`, `create_ceo`).

## 4. Database (main tables)

`institutions` (status pending/approved/rejected/suspended/removed) · `users` (role ceo/university_admin/student; CHECK constraints: CEO has no university, `can_manage_admins` only for admins) · `students` (roster + registration status, bound to one university and at most one user) · `university_applications` · `issuer_keys` (belong to a university; active/retired/revoked) · `certificates` (`format_version` 1 legacy, 2 PDF; `student_id`) · `audit_logs` (with `institution_id`) · `verification_history` · `platform_settings` · `auth_attempts` · `email_otps` · `schema_migrations` · `migration_review`.

## 5. Security model

Server-side authorization from DB state; university scoping inside service functions (a forged ID returns "not found"); global CSRF; rate limits (login per account and IP, recovery, applications, student registration, verification); OTP limits; session timeouts; HKDF key separation with fallback decryption for pre-HKDF data; parameterized SQL; audit of approvals, removals, suspensions and revocations. Automated checks include a route-map-driven matrix (`tests/test_security_matrix.py`) and an end-to-end workflow (`tests/test_end_to_end.py`).

## 6. Migration from the earlier design

`python -m certify.scripts.migrate --dry-run` migrates a **copy** and prints the account review (never password hashes). A real run takes a verified backup first (SQLite backup API + integrity check + row counts) and rolls back on failure; `--restore` restores a backup. Accounts are **not** blindly remapped: legacy admin → inactive CEO record (explicit promote needed); issuer → university admin only if their university is approved and they were active; verifier → student only with a verified affiliation, otherwise inactive. Every decision is stored in `migration_review`.

## 7. Testing

`python -m pytest -q` runs the full automated suite (migrations, security foundations, OTP login, CEO/university/student workflows, isolation, PDF issuance, public verification, end-to-end, security matrix).

## Limitations

- Email delivery needs SMTP settings in `.env`; without them OTP emails cannot be sent.
- A signing key lives on the application server (encrypted with the master key in `storage/`); there is no HSM or external PKI, and the master key must be backed up securely.
- Verification is online only; there is no offline verification, blockchain, or ML fraud detection. Fraud/Merkle/alert services exist but are not wired into the web interface.
- Rate limiting is per IP address as seen by Flask (behind a proxy, configure forwarding appropriately).
- A signed PDF cannot embed its own signature; authenticity is established by comparing the file's SHA-256 with the signed fingerprint on the server.
- Not yet done: manual browser/UI testing of every page, network-level testing (Nmap/Wireshark), third-party penetration testing, production deployment hardening (HTTPS termination, `CERTIFY_COOKIE_SECURE`).
