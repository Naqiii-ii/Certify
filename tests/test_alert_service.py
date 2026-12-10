import pytest

import certify.database.connection as db_connection
from certify.database.schema import create_tables
from certify.services.alert_service import (
    get_fraud_alerts,
    update_alert_status,
)


def setup_alert_test(tmp_path, monkeypatch):
    monkeypatch.setattr(
        db_connection,
        "DATABASE_PATH",
        tmp_path / "alert_test.db"
    )

    create_tables()
    connection = db_connection.get_connection()

    institution_id = connection.execute(
        """
        INSERT INTO institutions
        (institution_name, registration_number, status)
        VALUES (?, ?, ?)
        """,
        ("Alert Test University", "ALERT-001", "approved")
    ).lastrowid

    admin_id = connection.execute(
        """
        INSERT INTO users
        (institution_id, username, password_hash, role)
        VALUES (?, ?, ?, ?)
        """,
        (institution_id, "alert_admin", "test_hash", "admin")
    ).lastrowid

    issuer_id = connection.execute(
        """
        INSERT INTO users
        (institution_id, username, password_hash, role)
        VALUES (?, ?, ?, ?)
        """,
        (institution_id, "alert_issuer", "test_hash", "issuer")
    ).lastrowid

    key_id = connection.execute(
        """
        INSERT INTO issuer_keys (issuer_id, public_key)
        VALUES (?, ?)
        """,
        (issuer_id, "test-public-key")
    ).lastrowid

    connection.execute(
        """
        INSERT INTO certificates
        (
            certificate_id, institution_id, issuer_id, key_id,
            encrypted_data, nonce, certificate_hash,
            digital_signature, status
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            "ALERT-CERT-001", institution_id, issuer_id, key_id,
            b"test-data", b"123456789012", "test-hash",
            b"test-signature", "revoked"
        )
    )

    alert_id = connection.execute(
        """
        INSERT INTO fraud_alerts
        (certificate_id, alert_type, description)
        VALUES (?, ?, ?)
        """,
        (
            "ALERT-CERT-001",
            "CERTIFICATE_SECURITY_RULE",
            "Certificate has been revoked."
        )
    ).lastrowid

    connection.commit()
    connection.close()

    return admin_id, issuer_id, alert_id


def test_get_all_alerts(tmp_path, monkeypatch):
    setup_alert_test(tmp_path, monkeypatch)

    alerts = get_fraud_alerts()

    assert len(alerts) == 1
    assert alerts[0]["status"] == "open"


def test_filter_open_alerts(tmp_path, monkeypatch):
    setup_alert_test(tmp_path, monkeypatch)

    alerts = get_fraud_alerts("open")

    assert len(alerts) == 1


def test_admin_can_review_alert(tmp_path, monkeypatch):
    admin_id, _, alert_id = setup_alert_test(tmp_path, monkeypatch)

    assert update_alert_status(alert_id, "reviewed", admin_id) is True

    alerts = get_fraud_alerts("reviewed")

    assert len(alerts) == 1


def test_issuer_cannot_review_alert(tmp_path, monkeypatch):
    _, issuer_id, alert_id = setup_alert_test(tmp_path, monkeypatch)

    with pytest.raises(PermissionError):
        update_alert_status(alert_id, "reviewed", issuer_id)


def test_invalid_status_is_rejected(tmp_path, monkeypatch):
    setup_alert_test(tmp_path, monkeypatch)

    with pytest.raises(ValueError):
        get_fraud_alerts("invalid")


def test_unknown_alert_is_rejected(tmp_path, monkeypatch):
    admin_id, _, _ = setup_alert_test(tmp_path, monkeypatch)

    with pytest.raises(ValueError, match="Alert not found"):
        update_alert_status(9999, "resolved", admin_id)
