import pytest

import certify.database.connection as db_connection

from cryptography.hazmat.primitives import serialization

from certify.database.schema import create_tables
from certify.security.encryption import generate_encryption_key
from certify.security.signatures import generate_key_pair
from certify.services.certificate_service import issue_certificate
from certify.services.verification_service import verify_certificate


def setup_workflow_test(tmp_path, monkeypatch):
    monkeypatch.setattr(
        db_connection,
        "DATABASE_PATH",
        tmp_path / "workflow_test.db"
    )

    create_tables()
    connection = db_connection.get_connection()

    institution_id = connection.execute(
        """
        INSERT INTO institutions
        (institution_name, registration_number, status)
        VALUES (?, ?, 'approved')
        """,
        ("Workflow University", "WORKFLOW-001")
    ).lastrowid

    issuer_id = connection.execute(
        """
        INSERT INTO users
        (institution_id, username, password_hash, role)
        VALUES (?, ?, ?, 'university_admin')
        """,
        (institution_id, "workflow_issuer", "test_hash")
    ).lastrowid

    private_key, public_key = generate_key_pair()

    public_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode("utf-8")

    key_id = connection.execute(
        """
        INSERT INTO issuer_keys
        (issuer_id, public_key, key_status)
        VALUES (?, ?, 'active')
        """,
        (issuer_id, public_pem)
    ).lastrowid

    connection.commit()
    connection.close()

    aes_key = generate_encryption_key()

    return institution_id, issuer_id, key_id, aes_key, private_key


def test_complete_certificate_workflow(tmp_path, monkeypatch):
    institution_id, issuer_id, key_id, aes_key, private_key = (
        setup_workflow_test(tmp_path, monkeypatch)
    )

    certificate_data = {
        "student_name": "Naqeeb Ali",
        "degree": "BS Computer Science",
        "certificate_number": "CERT-2026-001"
    }

    certificate_id = issue_certificate(
        certificate_data,
        institution_id,
        issuer_id,
        key_id,
        aes_key,
        private_key
    )

    result = verify_certificate(certificate_id, aes_key)

    assert result["status"] == "Verified"
    assert result["certificate"] == certificate_data


def test_wrong_encryption_key_fails_verification(tmp_path, monkeypatch):
    institution_id, issuer_id, key_id, aes_key, private_key = (
        setup_workflow_test(tmp_path, monkeypatch)
    )

    certificate_id = issue_certificate(
        {"student_name": "Test Student"},
        institution_id,
        issuer_id,
        key_id,
        aes_key,
        private_key
    )

    wrong_key = generate_encryption_key()

    result = verify_certificate(certificate_id, wrong_key)

    assert result["status"] == "Invalid / Tampered"


def test_unknown_certificate_returns_not_found(tmp_path, monkeypatch):
    setup_workflow_test(tmp_path, monkeypatch)

    result = verify_certificate(
        "UNKNOWN-CERTIFICATE",
        generate_encryption_key()
    )

    assert result["status"] == "Not Found"


def test_modified_certificate_hash_is_detected(tmp_path, monkeypatch):
    institution_id, issuer_id, key_id, aes_key, private_key = (
        setup_workflow_test(tmp_path, monkeypatch)
    )

    certificate_id = issue_certificate(
        {"student_name": "Test Student"},
        institution_id,
        issuer_id,
        key_id,
        aes_key,
        private_key
    )

    connection = db_connection.get_connection()
    connection.execute(
        """
        UPDATE certificates
        SET certificate_hash = ?
        WHERE certificate_id = ?
        """,
        ("0" * 64, certificate_id)
    )
    connection.commit()
    connection.close()

    result = verify_certificate(certificate_id, aes_key)

    assert result["status"] == "Invalid / Tampered"

