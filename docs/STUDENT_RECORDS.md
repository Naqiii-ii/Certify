> **Superseded.** This document describes the earlier Admin / Issuer / Verifier design. The current roles, workflows and database are described in [PLATFORM.md](PLATFORM.md).

# Student Records and University Affiliation

CERTIFY keeps one central database. `institution_id` is the university ID:
every student record and every certificate carries the `institution_id` of
the university it belongs to.

## Tables

- `students(student_id, institution_id, student_number, full_name, email, status)`
  - `student_number` is unique **per university**; the same email may exist at
    two universities, but never twice at one.
- `user_affiliations(user_id, institution_id, student_id, verified_at)`
  - Written only by the server, after a matching student record was found.
  - `users.institution_id` (chosen at registration) is **not** proof of
    membership and grants nothing.

No student data ships with the project. Records must be imported by an
administrator.

## Admin import workflow

1. Create/approve the university (Dashboard > Create University).
2. Dashboard > Import Students, choose the university, upload a UTF-8 CSV:

   ```
   student_number,full_name,email
   S-1001,Alice Khan,alice@university.edu
   ```

3. Duplicates and invalid rows are skipped and listed; imports are audited
   (`STUDENTS_IMPORTED`).

## How a user is verified

After login + email OTP the dashboard asks for the university name. The server:

1. Finds the **approved** university by name (unknown and unapproved give the
   same "University Not Found" message).
2. Looks for an **active** student at that university whose email equals the
   user's **OTP-verified** account email.
3. Stores the affiliation. Verification access is then checked on every
   request and revoked automatically if the student is deactivated, the
   university is suspended, or the account email changes.

Verification, QR download and dynamic QR routes only serve certificates of the
user's own university; other universities' certificates look "Not Found".
Administrators are exempt. After 10 failed attempts in 15 minutes further
attempts are refused.
