import pytest

import certify.database.connection as db_connection

from cryptography.hazmat.primitives import serialization

from certify.database.schema import create_tables
from certify.security.encryption import generate_encryption_key
from certify.security.signatures import generate_key_pair
from certify.services.certificate_service import issue_certificate


def setup_certificate_test(tmp_path, monkeypatch, institution_status="approved"):
    monkeypatch.setattr(
        db_connection,
        "DATABASE_PATH",
        tmp_path / "certificate_test.db"
    )

    create_tables()
    connection = db_connection.get_connection()

    institution_id = connection.execute(
        """
        INSERT INTO institutions
        (institution_name, registration_number, status)
        VALUES (?, ?, ?)
        """,
        ("Test University", "TEST-001", institution_status)
    ).lastrowid

    issuer_id = connection.execute(
        """
        INSERT INTO users
        (institution_id, username, password_hash, role)
        VALUES (?, ?, ?, ?)
        """,
        (institution_id, "test_issuer", "test_hash", "university_admin")
    ).lastrowid

    private_key, public_key = generate_key_pair()

    public_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode("utf-8")

    key_id = connection.execute(
        """
        INSERT INTO issuer_keys (issuer_id, public_key, key_status)
        VALUES (?, ?, 'active')
        """,
        (issuer_id, public_pem)
    ).lastrowid

    connection.commit()
    connection.close()

    aes_key = generate_encryption_key()

    return institution_id, issuer_id, key_id, aes_key, private_key


def test_certificate_issuance(tmp_path, monkeypatch):
    institution_id, issuer_id, key_id, aes_key, private_key = (
        setup_certificate_test(tmp_path, monkeypatch)
    )

    certificate_id = issue_certificate(
        {
            "student_name": "Test Student",
            "degree": "BS Computer Science",
            "certificate_number": "CERT-001"
        },
        institution_id,
        issuer_id,
        key_id,
        aes_key,
        private_key
    )

    assert isinstance(certificate_id, str)
    assert len(certificate_id) > 0


def test_unapproved_institution_cannot_issue(tmp_path, monkeypatch):
    institution_id, issuer_id, key_id, aes_key, private_key = (
        setup_certificate_test(
            tmp_path,
            monkeypatch,
            institution_status="pending"
        )
    )

    with pytest.raises(PermissionError, match="Institution is not approved"):
        issue_certificate(
            {"student_name": "Test Student"},
            institution_id,
            issuer_id,
            key_id,
            aes_key,
            private_key
        )


def test_issuance_creates_audit_and_merkle_records(tmp_path, monkeypatch):
    institution_id, issuer_id, key_id, aes_key, private_key = (
        setup_certificate_test(tmp_path, monkeypatch)
    )

    certificate_id = issue_certificate(
        {
            "student_name": "Test Student",
            "degree": "BS Computer Science"
        },
        institution_id,
        issuer_id,
        key_id,
        aes_key,
        private_key
    )

    connection = db_connection.get_connection()

    audit = connection.execute(
        """
        SELECT action
        FROM audit_logs
        WHERE user_id = ?
        """,
        (issuer_id,)
    ).fetchone()

    merkle = connection.execute(
        """
        SELECT certificate_id, leaf_hash
        FROM merkle_records
        WHERE certificate_id = ?
        """,
        (certificate_id,)
    ).fetchone()

    connection.close()

    assert audit["action"] == "CERTIFICATE_ISSUED"
    assert merkle is not None
    assert len(merkle["leaf_hash"]) == 64


def test_wrong_private_key_cannot_issue(tmp_path, monkeypatch):
    institution_id, issuer_id, key_id, aes_key, _ = (
        setup_certificate_test(tmp_path, monkeypatch)
    )

    wrong_private_key, _ = generate_key_pair()

    with pytest.raises(PermissionError, match="RSA key pair validation failed"):
        issue_certificate(
            {"student_name": "Test Student"},
            institution_id,
            issuer_id,
            key_id,
            aes_key,
            wrong_private_key
        )
