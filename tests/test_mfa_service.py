import pytest
import pyotp

from werkzeug.security import generate_password_hash

import certify.database.connection as db_connection

from certify.database.schema import create_tables
from certify.security.encryption import generate_encryption_key
from certify.services.mfa_service import (
    setup_user_mfa,
    authenticate_with_mfa,
)


def setup_mfa_test(tmp_path, monkeypatch):
    monkeypatch.setattr(
        db_connection,
        "DATABASE_PATH",
        tmp_path / "mfa_test.db"
    )

    create_tables()
    connection = db_connection.get_connection()

    institution_id = connection.execute(
        """
        INSERT INTO institutions
        (institution_name, registration_number, status)
        VALUES (?, ?, ?)
        """,
        ("MFA Test University", "MFA-001", "approved")
    ).lastrowid

    user_id = connection.execute(
        """
        INSERT INTO users
        (institution_id, username, password_hash, role)
        VALUES (?, ?, ?, ?)
        """,
        (
            institution_id,
            "mfa_user",
            generate_password_hash("TestPassword123!", method="scrypt"),
            "university_admin"
        )
    ).lastrowid

    connection.commit()
    connection.close()

    aes_key = generate_encryption_key()

    return user_id, aes_key


def test_mfa_setup(tmp_path, monkeypatch):
    user_id, aes_key = setup_mfa_test(tmp_path, monkeypatch)

    result = setup_user_mfa(user_id, aes_key)

    assert result["secret"]
    assert "otpauth://" in result["provisioning_uri"]


def test_successful_mfa_login(tmp_path, monkeypatch):
    user_id, aes_key = setup_mfa_test(tmp_path, monkeypatch)

    result = setup_user_mfa(user_id, aes_key)
    otp = pyotp.TOTP(result["secret"]).now()

    user = authenticate_with_mfa(
        "mfa_user",
        "TestPassword123!",
        otp,
        aes_key
    )

    assert user is not None
    assert user["user_id"] == user_id


def test_wrong_otp_rejected(tmp_path, monkeypatch):
    user_id, aes_key = setup_mfa_test(tmp_path, monkeypatch)
    setup_user_mfa(user_id, aes_key)

    user = authenticate_with_mfa(
        "mfa_user",
        "TestPassword123!",
        "000000",
        aes_key
    )

    assert user is None


def test_wrong_password_rejected(tmp_path, monkeypatch):
    user_id, aes_key = setup_mfa_test(tmp_path, monkeypatch)

    result = setup_user_mfa(user_id, aes_key)
    otp = pyotp.TOTP(result["secret"]).now()

    user = authenticate_with_mfa(
        "mfa_user",
        "WrongPassword",
        otp,
        aes_key
    )

    assert user is None


def test_login_rejected_without_mfa_setup(tmp_path, monkeypatch):
    _, aes_key = setup_mfa_test(tmp_path, monkeypatch)

    user = authenticate_with_mfa(
        "mfa_user",
        "TestPassword123!",
        "123456",
        aes_key
    )

    assert user is None


def test_mfa_secret_is_encrypted_in_database(tmp_path, monkeypatch):
    user_id, aes_key = setup_mfa_test(tmp_path, monkeypatch)

    result = setup_user_mfa(user_id, aes_key)

    connection = db_connection.get_connection()
    stored_secret = connection.execute(
        "SELECT otp_secret_enc FROM users WHERE user_id = ?",
        (user_id,)
    ).fetchone()["otp_secret_enc"]
    connection.close()

    assert stored_secret is not None
    assert result["secret"].encode("utf-8") not in stored_secret
