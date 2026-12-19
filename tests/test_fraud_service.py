import pytest

import certify.database.connection as db_connection
from certify.database.schema import create_tables
from certify.services.fraud_service import analyze_certificate


def setup_fraud_test(tmp_path, monkeypatch):
    monkeypatch.setattr(
        db_connection,
        "DATABASE_PATH",
        tmp_path / "fraud_test.db"
    )

    create_tables()
    connection = db_connection.get_connection()

    institution_id = connection.execute(
        """
        INSERT INTO institutions
        (institution_name, registration_number, status)
        VALUES (?, ?, ?)
        """,
        ("Fraud Test University", "FRAUD-001", "approved")
    ).lastrowid

    issuer_id = connection.execute(
        """
        INSERT INTO users
        (institution_id, username, password_hash, role)
        VALUES (?, ?, ?, ?)
        """,
        (institution_id, "fraud_issuer", "test_hash", "university_admin")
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
            "FRAUD-CERT-001",
            institution_id,
            issuer_id,
            key_id,
            b"test-data",
            b"123456789012",
            "test-hash",
            b"test-signature",
            "active"
        )
    )

    connection.commit()
    connection.close()

    return issuer_id


def test_valid_certificate_has_low_risk(tmp_path, monkeypatch):
    setup_fraud_test(tmp_path, monkeypatch)

    result = analyze_certificate("FRAUD-CERT-001")

    assert result["risk_level"] == "Low"
    assert result["alerts"] == []


def test_revoked_certificate_has_high_risk(tmp_path, monkeypatch):
    setup_fraud_test(tmp_path, monkeypatch)

    connection = db_connection.get_connection()
    connection.execute(
        "UPDATE certificates SET status = 'revoked' WHERE certificate_id = ?",
        ("FRAUD-CERT-001",)
    )
    connection.commit()
    connection.close()

    result = analyze_certificate("FRAUD-CERT-001")

    assert result["risk_level"] == "High"
    assert len(result["alerts"]) > 0


def test_inactive_issuer_is_flagged(tmp_path, monkeypatch):
    setup_fraud_test(tmp_path, monkeypatch)

    connection = db_connection.get_connection()
    connection.execute(
        "UPDATE users SET is_active = 0 WHERE username = ?",
        ("fraud_issuer",)
    )
    connection.commit()
    connection.close()

    result = analyze_certificate("FRAUD-CERT-001")

    assert result["risk_level"] == "High"
    assert any("inactive" in alert for alert in result["alerts"])


def test_unknown_certificate_is_flagged(tmp_path, monkeypatch):
    setup_fraud_test(tmp_path, monkeypatch)

    result = analyze_certificate("UNKNOWN-CERTIFICATE")

    assert result["risk_level"] == "High"
    assert len(result["alerts"]) > 0


def test_fraud_alert_is_saved_in_database(tmp_path, monkeypatch):
    setup_fraud_test(tmp_path, monkeypatch)

    connection = db_connection.get_connection()
    connection.execute(
        "UPDATE certificates SET status = 'revoked' WHERE certificate_id = ?",
        ("FRAUD-CERT-001",)
    )
    connection.commit()
    connection.close()

    analyze_certificate("FRAUD-CERT-001")

    connection = db_connection.get_connection()
    alert = connection.execute(
        """
        SELECT alert_type, description
        FROM fraud_alerts
        WHERE certificate_id = ?
        """,
        ("FRAUD-CERT-001",)
    ).fetchone()
    connection.close()

    assert alert is not None
    assert alert["alert_type"] == "CERTIFICATE_SECURITY_RULE"
