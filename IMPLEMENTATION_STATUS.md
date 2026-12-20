# CERTIFY — IMPLEMENTATION STATUS (continuation record)

_Last updated: 2026-12-19 (Task 1 + Phase 1 foundations checkpoint)_

## 1. Objective
Modify the existing, almost-complete CERTIFY app (Flask + SQLite + RSA/SHA-256/AES-GCM)
to support: **CEO**, **University Admin**, **Student**, **Public Verifier (no account)**.
Minimal-change approach: reuse existing services/routes/crypto; no rewrite; no push without user permission.

## 2. Existing architecture (kept)
- Flask app `certify/server/`, single SQLite DB `storage/certify.db` (gitignored), services in `certify/services/`.
- Crypto kept: RSA-PSS signatures, SHA-256, AES-GCM, legacy certificate IDs `[A-Z]{2}[0-9]{4}`, QR services, Merkle/fraud/alert services.
- Email OTP (registration + login + resend + recovery) kept and reused.
- `app.py` was reduced to the app factory; routes live in `auth_routes.py`, `registration_routes.py`, `dashboard_routes.py`, `public_routes.py`, `security.py` (see "Simplification notes").

## 3. Completed (committed in checkpoint commit on this branch)
Phase-1 foundations, all tested:
- Roles are exactly `ceo`, `university_admin`, `student` (DB-derived every request, never from session).
- Versioned migration system (`certify/database/migrations.py`), verified backup, rollback, restore; CLI `python -m certify.scripts.migrate [--dry-run|--restore BACKUP]`.
- Migration 2: universities (`institutions`) with application statuses, users/students/issuer_keys rebuilt with CHECK constraints, `university_applications`, `migration_review`, `verification_history`, `platform_settings`, `auth_attempts`, audit `institution_id`. Legacy admin → INACTIVE `ceo` record (needs explicit promote); issuer/verifier mapped by reviewing real affiliation data, written to `migration_review`.
- Security: global CSRF, idle/absolute session timeout, secure cookie flags, CSP nonce + security headers, login rate limit (per account + per IP), recovery IP limit, hourly OTP email cap, DB-driven role decorators (`ceo_required`, `university_admin_required`, `student_required`).
- HKDF purpose-separated keys (`security/kdf.py`) with legacy master-key fallback (old encrypted private keys still load).
- Long random certificate ID generator (`CERT-XXXXX-XXXXX-XXXXX-XXXXX`) + legacy ID validators (not yet used by issuance).
- Keys now belong to a university (`issuer_keys.institution_id`); revocation scoped (CEO any, admin own university only).
- `notification_service.py` (best-effort approval/rejection emails) — added this session.
- `run.py` now calls `ensure_schema_current()` (refuses to run on an outdated DB; never silently migrates; `CERTIFY_AUTO_MIGRATE=1` opts in).

## 4. Incomplete / missing (NOT implemented yet)
- Task 4 (CEO): DONE: create_ceo.py, application flow, services for review/status/admin/student mgmt. MISSING: CEO dashboard routes/templates (still placeholder), scoped audit listing service, certificates list for CEO, settings page UI.
- (DONE, kept for history) Task 5 (University Admin):  roster add/CSV import (old `import_students_csv` was in deleted `affiliation_service.py`, copy at scratchpad `old/affiliation_service.py`, recreate scoped to own university), student approval, admin management, scoped audit.
- (DONE, kept for history) Task 6:  `register_choice.html` links to `register_student`/`register_university` endpoints that don't exist yet (BuildError on `/register` until built). Student dashboard placeholder. Two removed OTP tests (registration flow / recovery end-to-end) must be re-added.
- Task 7: PDF issuance (ReportLab), SHA-256 of PDF, RSA sign, student download. Not started (legacy JSON issuance still works).
- Task 8: public verification rewrite (limited fields, PDF upload, long IDs, fix static QR `/verify/<id>` which has no route). Currently an ungated port only.
- Task 9: docs (README still describes old model), full security test matrix, e2e.

## 5. Current phase / exact stopping point
Task 2 (Phase-1 foundations) is COMPLETE and green. Task 4 done so far: `create_ceo.py`; university application flow (`/register/university` + service); services `ceo_service.py` (approve/reject/suspend/reactivate/remove university, accepts_registrations, list), `account_service.py` (admin create/status/permission, student status/list; scoped by DB role so Task 5 reuses it), `_authz.py`. CEO dashboard DONE (certify/server/ceo_routes.py + templates/ceo/*, scoped `list_audit_logs`, `certificate_query_service`). Public verification stays login-free (public_routes.py, no auth decorator). Tasks 5+6 DONE: `/register/student`, `student_service.py` (register/roster/CSV/approve), `university_routes.py` + templates/university/*, student dashboard (status only). Task 7 DONE: `pdf_certificate_service.py` (ReportLab), `certificate_issue_service.py` (issue_pdf_certificate: SHA-256 of final PDF, RSA-PSS sign, AES-GCM at rest via HKDF keys, long CERT-XXXXX-XXXXX-XXXXX-XXXXX IDs, format_version=2), `certificate_routes.py` (admin issue+PDF, CEO PDF, student list/download/QR, ownership checks). Task 8 DONE: `public_verification_service.py` + new `public_routes.py` (login-free `/verify`, `/verify/<id>` static-QR target (fixed), `/verify-qr/<token>`; legacy AB1234 + CERT-… IDs; minimal public fields; PDF upload (5MB, .pdf, %PDF- magic, hash only, never stored); outcomes valid/invalid_signature/modified_document/revoked/unknown/issuer_suspended; verification_history with keyed client hash; 30/min/IP limit; rotated keys keep verifying). Homepage links to /verify. Next: **Task 9**: end-to-end flow test, security test matrix, docs (README + docs/), review unused code, final report. Merge to main only on user OK. (Task 3 migration code exists and is tested; the REAL user DB has not been migrated — see §7.)

## 6. Files (vs. last upstream commit 597aa40)
**Created:** `certify/database/migrations.py`, `certify/scripts/{__init__,migrate}.py`, `certify/security/{kdf,certificate_id}.py`, `certify/server/{security,auth_routes,dashboard_routes,public_routes,registration_routes}.py`, `certify/server/templates/{base,error,placeholder_dashboard,register_choice}.html`, `certify/services/{settings_service,rate_limit_service,notification_service}.py`, `tests/test_migrations.py`, `tests/test_security_foundations.py`, `IMPLEMENTATION_STATUS.md`.
**Modified:** `run.py`, `certify/database/schema.py`, `certify/server/app.py`, services (`alert, certificate, email_auth, email_otp, institution, key, login_auth, rbac, registration, revocation`), templates (`login, recover_registration, verify, verify_login, verify_registration` – CSRF token/nonce), `tests/conftest.py` + ~20 existing test files (role renames, CSRF client).
**Deleted:** `services/affiliation_service.py`, `tests/test_university_affiliation.py`, `tests/test_access_control.py`, templates `create_university, dashboard, import_students, register`.

## 7. Database migrations
- Migration 2 is applied ONLY to the sandbox DB `storage/certify.db` (a throwaway, not the user's real DB).
- **The user's real DB is NOT migrated.** Before running on it: `python -m certify.scripts.migrate --dry-run`, then `python -m certify.scripts.migrate` (takes verified backup in `storage/backups/`).

## 8. Tests (exact)
- `python -m pytest -q -p no:cacheprovider` → **454 passed** (+40 test_public_verification.py; 3 old verify/QR page tests updated to new wording; earlier 414) (+24 test_pdf_certificates.py; earlier 390) (+34 test_student_and_university.py: student registration, roster+CSV, approval, university admin dashboard, IDOR isolation; earlier 356) (CEO dashboard routes +32 in test_ceo_routes.py; earlier: 324) (0 failed, 0 errors). New: test_create_ceo.py 14, test_university_applications.py 25, test_ceo_and_accounts.py 24 (+261 baseline). Earlier in session before `notification_service` existed: 253 passed, 8 errors (fixture import) — fixed.
- Breakdown: `test_migrations.py` 20, `test_security_foundations.py` 54, remainder existing suites (adapted).
- Note: the "187 passing tests" figure was an intermediate count; the earlier main-branch baseline was 261 and old-model tests for removed features (affiliation gating, old access control) were intentionally removed/replaced.

## 9. Known issues
- `/register` page errors until `register_student` / `register_university` routes are built (Task 4/6).
- Static QR URL `/verify/<id>` has no route (pre-existing bug, Task 8).
- Legacy-admin record migrates inactive; CEO must be created/promoted via script (not built yet).
- README/docs outdated.

## 10. Next task + commands
```
cd certify && git status && python -m pytest -q -p no:cacheprovider   # expect 261 passed
# Next: CEO dashboard routes+templates using ceo_service/account_service/settings_service
```
Windows test command: `.\.venv\Scripts\python.exe -m pytest -q`

## 11. Git
- Branch: `feature/ceo-university-student-platform` (based on main @ 597aa40). Commit hash: see "Latest commit" line below.
- Foundation checkpoint commit: `0fc480a` (later commits follow it; run `git log --oneline -5` for the newest).
- Feature branch pushed to origin (user permission given 2026-12-19); remote was at `bbd680b`. `main` untouched. Push again only on user say-so (standing permission covers this feature branch only).

## 12. Simplification notes (possible unnecessary changes)
- Splitting `app.py` into route modules was done in the previous session; user said not to split just for cleanliness. It is already done and tested; reverting is possible but would cost rework — decision pending (default: leave).
- `verification_history` table is created but unused until Task 8; can be dropped if not needed.
- Tests for deleted features removed deliberately (old affiliation/university-gating replaced by roster+approval model).
