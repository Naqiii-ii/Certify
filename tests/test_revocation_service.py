import pytest

import certify.database.connection as db_connection

from certify.database.schema import create_tables
from certify.services.certificate_service import issue_certificate
from certify.services.revocation_service import revoke_certificate
from certify.security.encryption import generate_encryption_key
from certify.security.signatures import generate_key_pair


def setup_revocation_test(tmp_path, monkeypatch):
    monkeypatch.setattr(
        db_connection,
        "DATABASE_PATH",
        tmp_path / "revocation_test.db"
    )

    create_tables()
    connection = db_connection.get_connection()

    institution_id = connection.execute(
        """
        INSERT INTO institutions
        (institution_name, registration_number, status)
        VALUES (?, ?, ?)
        """,
        ("Test University", "REVOKE-001", "approved")
    ).lastrowid

    issuer_id = connection.execute(
        """
        INSERT INTO users
        (institution_id, username, password_hash, role)
        VALUES (?, ?, ?, ?)
        """,
        (institution_id, "test_issuer", "test_hash", "university_admin")
    ).lastrowid

    verifier_id = connection.execute(
        """
        INSERT INTO users
        (institution_id, username, password_hash, role)
        VALUES (?, ?, ?, ?)
        """,
        (institution_id, "test_verifier", "test_hash", "student")
    ).lastrowid

    private_key, public_key = generate_key_pair()

    from cryptography.hazmat.primitives import serialization

    public_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode("utf-8")

    key_id = connection.execute(
        """
        INSERT INTO issuer_keys (issuer_id, public_key)
        VALUES (?, ?)
        """,
        (issuer_id, public_pem)
    ).lastrowid

    connection.commit()
    connection.close()

    certificate_id = issue_certificate(
        {"student_name": "Test Student", "degree": "BSCS"},
        institution_id,
        issuer_id,
        key_id,
        generate_encryption_key(),
        private_key
    )

    return certificate_id, issuer_id, verifier_id


def test_issuer_can_revoke_own_certificate(tmp_path, monkeypatch):
    certificate_id, issuer_id, _ = setup_revocation_test(
        tmp_path, monkeypatch
    )

    result = revoke_certificate(
        certificate_id,
        issuer_id,
        "Issued in error"
    )

    assert result is True

    connection = db_connection.get_connection()
    record = connection.execute(
        "SELECT status, revoked_at, revocation_reason FROM certificates WHERE certificate_id = ?",
        (certificate_id,)
    ).fetchone()
    connection.close()

    assert record["status"] == "revoked"
    assert record["revoked_at"] is not None
    assert record["revocation_reason"] == "Issued in error"


def test_verifier_cannot_revoke_certificate(tmp_path, monkeypatch):
    certificate_id, _, verifier_id = setup_revocation_test(
        tmp_path, monkeypatch
    )

    with pytest.raises(PermissionError):
        revoke_certificate(
            certificate_id,
            verifier_id,
            "Test reason"
        )


def test_already_revoked_certificate_cannot_be_revoked_again(
    tmp_path, monkeypatch
):
    certificate_id, issuer_id, _ = setup_revocation_test(
        tmp_path, monkeypatch
    )

    revoke_certificate(certificate_id, issuer_id, "First reason")

    with pytest.raises(ValueError, match="already revoked"):
        revoke_certificate(certificate_id, issuer_id, "Second reason")


def test_empty_reason_is_rejected(tmp_path, monkeypatch):
    certificate_id, issuer_id, _ = setup_revocation_test(
        tmp_path, monkeypatch
    )

    with pytest.raises(ValueError, match="reason is required"):
        revoke_certificate(certificate_id, issuer_id, "   ")
