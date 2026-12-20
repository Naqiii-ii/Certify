# CERTIFY

### Digital Certificate Authentication & Verification Platform

A Python/Flask platform where universities issue **digitally signed PDF certificates** and anyone can verify them **without an account**. Developed by Naqeeb Ali as an Information Security semester project (BSCS).

## Roles

| Role | Account? | What they do |
|---|---|---|
| **CEO** | yes (created only by a setup script) | Approves/rejects university applications; manages universities, university admins and students platform-wide; views all certificates and audit logs; revokes certificates; changes platform security settings |
| **University Admin** | yes (after CEO approval) | Manages **only their own university**: roster, student approval, certificate issuing/revoking, own audit history; manages other admins only if the CEO granted that permission |
| **Student** | yes (after university approval) | Registers with their roll number, sees approval status, views/downloads their own certificates and QR codes |
| **Public Verifier** | **no account** | Verifies a certificate by ID, QR code or by uploading the PDF |

## Quick start

```bash
python -m venv .venv && .venv\Scripts\activate        # Windows (use source .venv/bin/activate on Linux/macOS)
pip install -r requirements.txt
copy .env.example .env                                  # then fill in SMTP + secrets (never commit .env)

python -m certify.scripts.migrate --dry-run             # existing database? review first (nothing is changed)
python -m certify.scripts.migrate                       # verified backup, then migrate
python -m certify.scripts.create_ceo                    # create the CEO (password prompt is hidden)
python run.py                                           # http://127.0.0.1:5000

python -m pytest -q                                     # run the automated tests
```

`run.py` refuses to start on an outdated database and never migrates silently. An existing legacy admin account becomes an **inactive** CEO record during migration; activate it with `python -m certify.scripts.create_ceo --promote USERNAME`.

## Security features (implemented and covered by automated tests)

- **SHA-256** fingerprint of the final certificate PDF; **RSA-3072 (PSS) digital signature** with a per-university key
- **AES-256-GCM** encryption of stored PDFs, certificate metadata and private keys, with **HKDF** purpose-separated keys (old records stay readable)
- **Email OTP** at registration and login (hashed codes, 5-minute expiry, attempt limits, resend cooldown, hourly email cap)
- Server-side **role checks read from the database on every request** (session never stores the role), cross-university isolation, IDOR protection
- **Global CSRF** protection, login rate limiting (per account and per IP), idle/absolute **session timeouts**, secure cookie flags, CSP + security headers
- Parameterized SQL everywhere; PDF text rendered through a canvas (no markup injection)
- Soft removal/deactivation (history is never deleted); sensitive actions are **audited**
- Versioned database **migrations with verified backups**, rollback and restore

See [docs/PLATFORM.md](docs/PLATFORM.md) for workflows, database design, security model, migration and limitations.

## Verification results

Valid · Invalid digital signature · Modified document · Revoked · Certificate not found · Issuer suspended or not approved. Public results show only: student name, degree/program, issuing university, issue date, status. Roll numbers, emails and other records are never shown.

## Technology

Python 3, Flask, SQLite, `cryptography` (RSA, AES-GCM, HKDF), ReportLab (PDF), qrcode, pytest.

## Scope and limitations

See [docs/PLATFORM.md](docs/PLATFORM.md#limitations). Network-level testing tools (e.g. Nmap, Wireshark) and manual penetration testing are **not** part of the automated suite and no results from them are claimed here.

## Educational notice

This project is for education and controlled demonstrations.

**Author:** Naqeeb Ali
