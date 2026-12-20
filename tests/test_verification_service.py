import pytest

from cryptography.hazmat.primitives import serialization

import certify.database.connection as db_connection

from certify.database.schema import create_tables
from certify.services.certificate_service import issue_certificate
from certify.services.verification_service import verify_certificate
from certify.security.encryption import generate_encryption_key


def setup_certificate(tmp_path, monkeypatch):
    monkeypatch.setattr(
        db_connection,
        "DATABASE_PATH",
        tmp_path / "verification_test.db"
    )

    create_tables()

    connection = db_connection.get_connection()

    institution_id = connection.execute(
        """
        INSERT INTO institutions
        (institution_name, registration_number, status)
        VALUES (?, ?, ?)
        """,
        ("Test University", "VERIFY-001", "approved")
    ).lastrowid

    issuer_id = connection.execute(
        """
        INSERT INTO users
        (institution_id, username, password_hash, role)
        VALUES (?, ?, ?, ?)
        """,
        (institution_id, "issuer_test", "test_hash", "university_admin")
    ).lastrowid

    connection.commit()
    connection.close()

    from certify.security.signatures import generate_key_pair

    private_key, public_key = generate_key_pair()

    public_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode("utf-8")

    connection = db_connection.get_connection()

    key_id = connection.execute(
        """
        INSERT INTO issuer_keys (issuer_id, public_key)
        VALUES (?, ?)
        """,
        (issuer_id, public_pem)
    ).lastrowid

    connection.commit()
    connection.close()

    aes_key = generate_encryption_key()

    certificate_id = issue_certificate(
        {"student_name": "Test Student", "degree": "BSCS"},
        institution_id,
        issuer_id,
        key_id,
        aes_key,
        private_key
    )

    return certificate_id, aes_key


def test_valid_certificate_verification(tmp_path, monkeypatch):
    certificate_id, aes_key = setup_certificate(
        tmp_path, monkeypatch
    )

    result = verify_certificate(certificate_id, aes_key)

    assert result["status"] == "Verified"
    assert result["certificate"]["degree"] == "BSCS"


def test_unknown_certificate(tmp_path, monkeypatch):
    setup_certificate(tmp_path, monkeypatch)

    result = verify_certificate("unknown-certificate-id", b"x" * 32)

    assert result["status"] == "Not Found"


def test_revoked_certificate(tmp_path, monkeypatch):
    certificate_id, aes_key = setup_certificate(
        tmp_path, monkeypatch
    )

    connection = db_connection.get_connection()

    connection.execute(
        """
        UPDATE certificates
        SET status = 'revoked'
        WHERE certificate_id = ?
        """,
        (certificate_id,)
    )

    connection.commit()
    connection.close()

    result = verify_certificate(certificate_id, aes_key)

    assert result["status"] == "Revoked"


def test_wrong_encryption_key(tmp_path, monkeypatch):
    certificate_id, _ = setup_certificate(
        tmp_path, monkeypatch
    )

    result = verify_certificate(
        certificate_id,
        generate_encryption_key()
    )

    assert result["status"] == "Invalid / Tampered"

@pytest.mark.parametrize(
    "invalid_id",
    [
        "5c7e2ad2-142d-4d05-96a1-72c8d4e5e286",
        "nd3833",
        "ND383",
        "ND38330",
    ]
)
def test_invalid_certificate_id_format(invalid_id):
    result = verify_certificate(invalid_id, b"x" * 32)

    assert result["status"] == "Not Found"


def test_non_string_certificate_id():
    result = verify_certificate(None, b"x" * 32)

    assert result["status"] == "Not Found"
