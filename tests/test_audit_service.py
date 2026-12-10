import pytest

import certify.database.connection as db_connection

from certify.database.schema import create_tables
from certify.services.audit_service import (
    record_audit_event,
    get_audit_logs,
)


def setup_audit_test(tmp_path, monkeypatch):
    monkeypatch.setattr(
        db_connection,
        "DATABASE_PATH",
        tmp_path / "audit_test.db"
    )

    create_tables()
    connection = db_connection.get_connection()

    institution_id = connection.execute(
        """
        INSERT INTO institutions
        (institution_name, registration_number, status)
        VALUES (?, ?, ?)
        """,
        ("Audit Test University", "AUDIT-001", "approved")
    ).lastrowid

    user_id = connection.execute(
        """
        INSERT INTO users
        (institution_id, username, password_hash, role)
        VALUES (?, ?, ?, ?)
        """,
        (institution_id, "audit_admin", "test_hash", "admin")
    ).lastrowid

    connection.commit()
    connection.close()

    return user_id


def test_record_audit_event(tmp_path, monkeypatch):
    user_id = setup_audit_test(tmp_path, monkeypatch)

    log_id = record_audit_event(
        user_id,
        "TEST_ACTION",
        "Testing audit log."
    )

    assert isinstance(log_id, int)
    assert log_id > 0


def test_retrieve_audit_logs(tmp_path, monkeypatch):
    user_id = setup_audit_test(tmp_path, monkeypatch)

    record_audit_event(
        user_id,
        "CERTIFICATE_ISSUED",
        "Test certificate issued."
    )

    logs = get_audit_logs()

    assert len(logs) == 1
    assert logs[0]["action"] == "CERTIFICATE_ISSUED"


def test_filter_logs_by_user(tmp_path, monkeypatch):
    user_id = setup_audit_test(tmp_path, monkeypatch)

    record_audit_event(user_id, "LOGIN", "User logged in.")

    logs = get_audit_logs(user_id=user_id)

    assert len(logs) == 1
    assert logs[0]["user_id"] == user_id


def test_filter_logs_by_action(tmp_path, monkeypatch):
    user_id = setup_audit_test(tmp_path, monkeypatch)

    record_audit_event(user_id, "LOGIN", "Login event.")
    record_audit_event(user_id, "LOGOUT", "Logout event.")

    logs = get_audit_logs(action="LOGIN")

    assert len(logs) == 1
    assert logs[0]["action"] == "LOGIN"


def test_empty_action_is_rejected(tmp_path, monkeypatch):
    user_id = setup_audit_test(tmp_path, monkeypatch)

    with pytest.raises(ValueError):
        record_audit_event(user_id, "", "Some details")


def test_empty_details_are_rejected(tmp_path, monkeypatch):
    user_id = setup_audit_test(tmp_path, monkeypatch)

    with pytest.raises(ValueError):
        record_audit_event(user_id, "LOGIN", "  ")


def test_system_event_without_user(tmp_path, monkeypatch):
    setup_audit_test(tmp_path, monkeypatch)

    record_audit_event(
        None,
        "SYSTEM_EVENT",
        "Automated system activity."
    )

    logs = get_audit_logs()

    assert len(logs) == 1
    assert logs[0]["user_id"] is None
