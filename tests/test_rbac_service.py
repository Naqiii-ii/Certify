import pytest

import certify.database.connection as db_connection

from certify.database.schema import create_tables
from certify.services.rbac_service import (
    check_permission,
    require_permission,
)


def setup_rbac_test(tmp_path, monkeypatch):
    monkeypatch.setattr(
        db_connection,
        "DATABASE_PATH",
        tmp_path / "rbac_test.db"
    )

    create_tables()
    connection = db_connection.get_connection()

    institution_id = connection.execute(
        """
        INSERT INTO institutions
        (institution_name, registration_number, status)
        VALUES (?, ?, ?)
        """,
        ("RBAC Test University", "RBAC-001", "approved")
    ).lastrowid

    users = {}

    for role in ("ceo", "university_admin", "student"):
        users[role] = connection.execute(
            """
            INSERT INTO users
            (institution_id, username, password_hash, role)
            VALUES (?, ?, ?, ?)
            """,
            (
                None if role == "ceo" else institution_id,
                f"test_{role}",
                "test_hash",
                role
            )
        ).lastrowid

    connection.commit()
    connection.close()

    return users


def test_admin_permission(tmp_path, monkeypatch):
    users = setup_rbac_test(tmp_path, monkeypatch)

    assert check_permission(users["ceo"], ["ceo"]) is True


def test_issuer_permission(tmp_path, monkeypatch):
    users = setup_rbac_test(tmp_path, monkeypatch)

    assert check_permission(users["university_admin"], ["university_admin"]) is True


def test_verifier_cannot_access_admin_action(tmp_path, monkeypatch):
    users = setup_rbac_test(tmp_path, monkeypatch)

    assert check_permission(users["student"], ["ceo"]) is False


def test_user_can_have_multiple_allowed_roles(tmp_path, monkeypatch):
    users = setup_rbac_test(tmp_path, monkeypatch)

    assert check_permission(
        users["university_admin"],
        ["ceo", "university_admin"]
    ) is True


def test_inactive_user_is_rejected(tmp_path, monkeypatch):
    users = setup_rbac_test(tmp_path, monkeypatch)

    connection = db_connection.get_connection()
    connection.execute(
        "UPDATE users SET is_active = 0 WHERE user_id = ?",
        (users["ceo"],)
    )
    connection.commit()
    connection.close()

    assert check_permission(users["ceo"], ["ceo"]) is False


def test_require_permission_rejects_wrong_role(tmp_path, monkeypatch):
    users = setup_rbac_test(tmp_path, monkeypatch)

    with pytest.raises(PermissionError):
        require_permission(users["student"], ["ceo"])


def test_invalid_role_is_rejected(tmp_path, monkeypatch):
    users = setup_rbac_test(tmp_path, monkeypatch)

    with pytest.raises(ValueError):
        check_permission(users["ceo"], ["superuser"])


def test_empty_allowed_roles_are_rejected(tmp_path, monkeypatch):
    users = setup_rbac_test(tmp_path, monkeypatch)

    with pytest.raises(ValueError):
        check_permission(users["ceo"], [])
