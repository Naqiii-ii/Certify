"""Public (login-free) certificate verification.

Order of checks (first failing check decides the outcome):
  1. record exists                      -> else UNKNOWN
  2. issuing university is approved     -> else ISSUER_SUSPENDED
  3. certificate not revoked            -> else REVOKED
  4. issuer key trusted + RSA signature -> else INVALID_SIGNATURE
  5. stored record/PDF fingerprint      -> else MODIFIED_DOCUMENT
  6. uploaded PDF fingerprint (if any)  -> else MODIFIED_DOCUMENT
Only a minimal, non-sensitive set of fields is ever returned.
"""

import hashlib
import json

from cryptography.hazmat.primitives import serialization

from certify.database.connection import get_connection
from certify.security.certificate_id import normalize_certificate_id
from certify.security.hashing import calculate_hash
from certify.security.kdf import (
    PURPOSE_CERTIFICATE_DATA, PURPOSE_CLIENT_HASH, decrypt_for, derive_key,
)
from certify.security.master_key import get_master_key
from certify.security.signatures import verify_signature

VALID = "valid"
INVALID_SIGNATURE = "invalid_signature"
MODIFIED = "modified_document"
REVOKED = "revoked"
UNKNOWN = "unknown"
ISSUER_SUSPENDED = "issuer_suspended"

LABELS = {
    VALID: "Valid certificate",
    INVALID_SIGNATURE: "Invalid digital signature",
    MODIFIED: "Modified document",
    REVOKED: "Revoked certificate",
    UNKNOWN: "Certificate not found",
    ISSUER_SUSPENDED: "Issuer suspended or not approved",
}

MESSAGES = {
    VALID: "The digital signature and document fingerprint are intact.",
    INVALID_SIGNATURE: "The digital signature does not match the issuing "
                       "university. Do not trust this certificate.",
    MODIFIED: "The certificate or the document you supplied differs from "
              "what the university issued.",
    REVOKED: "The issuing university has revoked this certificate.",
    UNKNOWN: "No issued certificate matches this reference.",
    ISSUER_SUSPENDED: "The issuing university is currently suspended or no "
                      "longer approved on CERTIFY.",
}

MAX_PDF_BYTES = 5 * 1024 * 1024
PDF_MAGIC = b"%PDF-"


class UploadError(ValueError):
    """The uploaded file is not an acceptable PDF."""


def validate_pdf_upload(filename, data):
    if not filename or not filename.lower().endswith(".pdf"):
        raise UploadError("Please upload a PDF file (.pdf).")
    if not data:
        raise UploadError("The uploaded file is empty.")
    if len(data) > MAX_PDF_BYTES:
        raise UploadError("The PDF is too large (maximum 5 MB).")
    if not data.startswith(PDF_MAGIC):
        raise UploadError("The file is not a valid PDF.")
    return data


def _result(outcome, public=None, uploaded=None, certificate_id=None):
    return {
        "outcome": outcome,
        "label": LABELS[outcome],
        "message": MESSAGES[outcome],
        "ok": outcome == VALID,
        "certificate_id": certificate_id,
        "certificate": public,
        "uploaded": uploaded,       # None | "match" | "mismatch" | "not_available"
    }


_LEGACY_NAME_KEYS = ("student_name", "name", "student")


def _public_fields(record, metadata):
    """The ONLY data shown publicly. Everything else is dropped here."""

    def pick(*keys):
        for key in keys:
            value = metadata.get(key)
            if isinstance(value, str) and value.strip():
                return value.strip()[:200]
        return ""

    program = pick("program")
    return {
        "student_name": pick(*_LEGACY_NAME_KEYS),
        "degree": pick("degree"),
        "program": program,
        "university": record["institution_name"],
        "issue_date": pick("issue_date") or str(record["issued_at"] or "")[:10],
        "status": "Revoked" if record["status"] == "revoked" else "Active",
    }


def _load_metadata(record, master):
    plain = decrypt_for(master, PURPOSE_CERTIFICATE_DATA,
                        record["encrypted_data"], record["nonce"])
    return plain, json.loads(plain.decode("utf-8"))


def verify_public(certificate_id=None, pdf_bytes=None):
    """Verify by ID, by uploaded PDF, or both. Never raises for bad input."""

    master = get_master_key()
    uploaded_hash = hashlib.sha256(pdf_bytes).hexdigest() if pdf_bytes else None
    cid = normalize_certificate_id(certificate_id) if certificate_id else None

    if certificate_id and cid is None:
        return _result(UNKNOWN)

    connection = get_connection()
    try:
        select = """
            SELECT c.*, i.status AS institution_status, i.institution_name,
                   k.public_key, k.key_status
            FROM certificates c
            JOIN institutions i ON i.institution_id = c.institution_id
            JOIN issuer_keys k ON k.key_id = c.key_id
        """
        if cid:
            record = connection.execute(
                select + " WHERE c.certificate_id = ?", (cid,)).fetchone()
        elif uploaded_hash:
            # Upload-only: find the certificate this exact file belongs to.
            record = connection.execute(
                select + " WHERE c.certificate_hash = ? AND "
                "c.format_version = 2", (uploaded_hash,)).fetchone()
        else:
            return _result(UNKNOWN)

        if record is None:
            return _result(UNKNOWN, uploaded=None if cid else "mismatch")

        cid = record["certificate_id"]

        # 2. issuer standing
        if record["institution_status"] != "approved":
            return _result(ISSUER_SUSPENDED, certificate_id=cid)

        try:
            plain, metadata = _load_metadata(record, master)
        except Exception:
            return _result(MODIFIED, certificate_id=cid)

        public = _public_fields(record, metadata)

        # 3. revoked
        if record["status"] == "revoked":
            return _result(REVOKED, public, certificate_id=cid)

        # 4. signature (key may be retired after rotation, never revoked)
        try:
            if record["key_status"] not in ("active", "retired"):
                raise ValueError("untrusted key")
            public_key = serialization.load_pem_public_key(
                record["public_key"].encode("utf-8"))
            if not verify_signature(
                    public_key, record["certificate_hash"].encode("ascii"),
                    record["digital_signature"]):
                raise ValueError("bad signature")
        except Exception:
            return _result(INVALID_SIGNATURE, public, certificate_id=cid)

        # 5. stored data fingerprint
        if record["format_version"] == 2:
            from certify.services.certificate_issue_service import (
                read_certificate_pdf,
            )
            try:
                stored_hash = calculate_hash(read_certificate_pdf(cid))
            except Exception:
                return _result(MODIFIED, public, certificate_id=cid)
            if stored_hash != record["certificate_hash"]:
                return _result(MODIFIED, public, certificate_id=cid)
        elif calculate_hash(plain) != record["certificate_hash"]:
            return _result(MODIFIED, public, certificate_id=cid)

        # 6. uploaded document
        uploaded = None
        if uploaded_hash is not None:
            if record["format_version"] != 2:
                uploaded = "not_available"
            elif uploaded_hash == record["certificate_hash"]:
                uploaded = "match"
            else:
                return _result(MODIFIED, public, "mismatch", cid)

        return _result(VALID, public, uploaded, cid)

    finally:
        connection.close()


def client_fingerprint(ip):
    """Keyed hash of the client address: abuse control without storing IPs."""
    key = derive_key(get_master_key(), PURPOSE_CLIENT_HASH)
    return hashlib.sha256(key + (ip or "unknown").encode()).hexdigest()[:32]


def record_verification(certificate_id, outcome, method, ip):
    connection = get_connection()
    try:
        connection.execute(
            "INSERT INTO verification_history "
            "(certificate_id, outcome, method, client_hash) "
            "VALUES (?, ?, ?, ?)",
            (certificate_id, outcome, method, client_fingerprint(ip)))
        connection.commit()
    finally:
        connection.close()
