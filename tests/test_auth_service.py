import pytest
from werkzeug.security import generate_password_hash

import certify.database.connection as db_connection

from certify.database.schema import create_tables
from certify.services.auth_service import authenticate_user


def setup_auth_test(tmp_path, monkeypatch):
    monkeypatch.setattr(
        db_connection,
        "DATABASE_PATH",
        tmp_path / "auth_test.db"
    )

    create_tables()
    connection = db_connection.get_connection()

    institution_id = connection.execute(
        """
        INSERT INTO institutions
        (institution_name, registration_number, status)
        VALUES (?, ?, ?)
        """,
        ("Auth Test University", "AUTH-001", "approved")
    ).lastrowid

    password_hash = generate_password_hash(
        "TestPassword123!",
        method="scrypt"
    )

    user_id = connection.execute(
        """
        INSERT INTO users
        (institution_id, username, password_hash, role)
        VALUES (?, ?, ?, ?)
        """,
        (
            institution_id,
            "test_issuer",
            password_hash,
            "university_admin"
        )
    ).lastrowid

    connection.commit()
    connection.close()

    return user_id


def test_successful_login(tmp_path, monkeypatch):
    setup_auth_test(tmp_path, monkeypatch)

    user = authenticate_user(
        "test_issuer",
        "TestPassword123!"
    )

    assert user is not None
    assert user["username"] == "test_issuer"
    assert user["role"] == "university_admin"


def test_wrong_password_rejected(tmp_path, monkeypatch):
    setup_auth_test(tmp_path, monkeypatch)

    user = authenticate_user(
        "test_issuer",
        "WrongPassword"
    )

    assert user is None


def test_unknown_username_rejected(tmp_path, monkeypatch):
    setup_auth_test(tmp_path, monkeypatch)

    user = authenticate_user(
        "unknown_user",
        "TestPassword123!"
    )

    assert user is None


def test_inactive_user_cannot_login(tmp_path, monkeypatch):
    user_id = setup_auth_test(tmp_path, monkeypatch)

    connection = db_connection.get_connection()
    connection.execute(
        "UPDATE users SET is_active = 0 WHERE user_id = ?",
        (user_id,)
    )
    connection.commit()
    connection.close()

    user = authenticate_user(
        "test_issuer",
        "TestPassword123!"
    )

    assert user is None


def test_successful_login_creates_audit_log(tmp_path, monkeypatch):
    user_id = setup_auth_test(tmp_path, monkeypatch)

    authenticate_user(
        "test_issuer",
        "TestPassword123!"
    )

    connection = db_connection.get_connection()
    log = connection.execute(
        """
        SELECT action, user_id
        FROM audit_logs
        WHERE action = ?
        """,
        ("USER_LOGIN",)
    ).fetchone()
    connection.close()

    assert log is not None
    assert log["user_id"] == user_id
