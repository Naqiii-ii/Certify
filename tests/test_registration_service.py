import pytest
from werkzeug.security import check_password_hash

import certify.database.connection as db_connection
from certify.database.schema import create_tables
from certify.services.registration_service import (
    get_approved_institutions,
    register_user,
)


@pytest.fixture
def registration_db(tmp_path, monkeypatch):
    database_path = tmp_path / "registration_test.db"
    monkeypatch.setattr(db_connection, "DATABASE_PATH", database_path)
    create_tables()

    connection = db_connection.get_connection()
    connection.execute("""
        INSERT INTO institutions (
            institution_name, registration_number, status
        ) VALUES (?, ?, 'approved')
    """, ("Approved University", "REG-001"))
    connection.commit()
    connection.close()

    return database_path


def test_get_approved_institutions(registration_db):
    institutions = get_approved_institutions()

    assert len(institutions) == 1
    assert institutions[0]["institution_name"] == "Approved University"


def test_register_user_with_existing_institution(registration_db):
    result = register_user(
        "existing_user",
        "existing@example.com",
        "StrongPassword123",
        institution_id=1
    )

    assert result["role"] == "verifier"
    assert result["institution_status"] == "approved"

    connection = db_connection.get_connection()
    user = connection.execute(
        "SELECT * FROM users WHERE user_id = ?",
        (result["user_id"],)
    ).fetchone()
    connection.close()

    assert user["email_verified"] == 0
    assert user["role"] == "verifier"
    assert check_password_hash(
        user["password_hash"], "StrongPassword123"
    )


def test_register_user_with_new_institution(registration_db):
    result = register_user(
        "new_user",
        "new@example.com",
        "StrongPassword123",
        new_institution_name="New University",
        new_registration_number="REG-NEW"
    )

    assert result["institution_status"] == "pending"

    connection = db_connection.get_connection()
    institution = connection.execute(
        "SELECT * FROM institutions WHERE institution_id = ?",
        (result["institution_id"],)
    ).fetchone()
    connection.close()

    assert institution["status"] == "pending"
    assert institution["institution_name"] == "New University"


def test_duplicate_email_is_rejected(registration_db):
    register_user(
        "first_user",
        "same@example.com",
        "StrongPassword123",
        institution_id=1
    )

    with pytest.raises(ValueError):
        register_user(
            "second_user",
            "SAME@example.com",
            "StrongPassword123",
            institution_id=1
        )


def test_unapproved_institution_is_rejected(registration_db):
    connection = db_connection.get_connection()
    cursor = connection.execute("""
        INSERT INTO institutions (
            institution_name, registration_number, status
        ) VALUES (?, ?, 'pending')
    """, ("Pending University", "REG-PENDING"))
    pending_id = cursor.lastrowid
    connection.commit()
    connection.close()

    with pytest.raises(ValueError):
        register_user(
            "pending_user",
            "pending@example.com",
            "StrongPassword123",
            institution_id=pending_id
        )


def test_public_registration_cannot_choose_role(registration_db):
    result = register_user(
        "safe_user",
        "safe@example.com",
        "StrongPassword123",
        institution_id=1
    )

    assert result["role"] == "verifier"
