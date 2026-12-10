import pytest
import sqlite3

import certify.database.connection as db_connection

from certify.database.schema import create_tables
from certify.services.institution_service import (
    register_institution,
    review_institution,
    get_institutions,
)


def setup_institution_test(tmp_path, monkeypatch):
    monkeypatch.setattr(
        db_connection,
        "DATABASE_PATH",
        tmp_path / "institution_test.db"
    )

    create_tables()
    connection = db_connection.get_connection()

    institution_id = connection.execute(
        """
        INSERT INTO institutions
        (institution_name, registration_number, status)
        VALUES (?, ?, ?)
        """,
        ("Admin University", "ADMIN-001", "approved")
    ).lastrowid

    admin_id = connection.execute(
        """
        INSERT INTO users
        (institution_id, username, password_hash, role)
        VALUES (?, ?, ?, ?)
        """,
        (institution_id, "institution_admin", "test_hash", "admin")
    ).lastrowid

    connection.commit()
    connection.close()

    return admin_id


def test_register_institution(tmp_path, monkeypatch):
    setup_institution_test(tmp_path, monkeypatch)

    institution_id = register_institution(
        "New University",
        "NEW-001"
    )

    institutions = get_institutions("pending")

    assert institution_id > 0
    assert len(institutions) == 1
    assert institutions[0]["institution_name"] == "New University"


def test_admin_can_approve_institution(tmp_path, monkeypatch):
    admin_id = setup_institution_test(tmp_path, monkeypatch)

    institution_id = register_institution(
        "Approval University",
        "APPROVE-001"
    )

    assert review_institution(
        institution_id,
        admin_id,
        "approved"
    ) is True

    assert len(get_institutions("approved")) == 2


def test_admin_can_suspend_pending_institution(tmp_path, monkeypatch):
    admin_id = setup_institution_test(tmp_path, monkeypatch)

    institution_id = register_institution(
        "Suspension University",
        "SUSPEND-001"
    )

    review_institution(
        institution_id,
        admin_id,
        "suspended"
    )

    institutions = get_institutions("suspended")

    assert len(institutions) == 1


def test_non_admin_cannot_review_institution(tmp_path, monkeypatch):
    admin_id = setup_institution_test(tmp_path, monkeypatch)

    connection = db_connection.get_connection()
    institution_id = connection.execute(
        """
        INSERT INTO institutions
        (institution_name, registration_number, status)
        VALUES (?, ?, ?)
        """,
        ("Pending University", "PENDING-001", "pending")
    ).lastrowid

    issuer_id = connection.execute(
        """
        INSERT INTO users
        (institution_id, username, password_hash, role)
        VALUES (?, ?, ?, ?)
        """,
        (institution_id, "institution_issuer", "test_hash", "issuer")
    ).lastrowid

    connection.commit()
    connection.close()

    with pytest.raises(PermissionError):
        review_institution(institution_id, issuer_id, "approved")


def test_invalid_institution_status(tmp_path, monkeypatch):
    admin_id = setup_institution_test(tmp_path, monkeypatch)

    institution_id = register_institution(
        "Status University",
        "STATUS-001"
    )

    with pytest.raises(ValueError):
        review_institution(institution_id, admin_id, "rejected")


def test_empty_institution_name_rejected(tmp_path, monkeypatch):
    setup_institution_test(tmp_path, monkeypatch)

    with pytest.raises(ValueError):
        register_institution("", "EMPTY-001")


def test_duplicate_registration_number_rejected(tmp_path, monkeypatch):
    setup_institution_test(tmp_path, monkeypatch)

    register_institution("First University", "DUPLICATE-001")

    with pytest.raises(sqlite3.IntegrityError):
        register_institution("Second University", "DUPLICATE-001")


def test_already_reviewed_institution_cannot_be_reviewed_again(
    tmp_path, monkeypatch
):
    admin_id = setup_institution_test(tmp_path, monkeypatch)

    institution_id = register_institution(
        "Reviewed University",
        "REVIEWED-001"
    )

    review_institution(institution_id, admin_id, "approved")

    with pytest.raises(ValueError, match="Only pending"):
        review_institution(institution_id, admin_id, "suspended")
