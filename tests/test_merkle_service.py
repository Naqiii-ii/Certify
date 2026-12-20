import pytest

import certify.database.connection as db_connection

from certify.database.schema import create_tables
from certify.services.merkle_service import (
    create_merkle_checkpoint,
    verify_merkle_checkpoint,
)


def setup_merkle_database(tmp_path, monkeypatch):
    monkeypatch.setattr(
        db_connection,
        "DATABASE_PATH",
        tmp_path / "merkle_test.db"
    )

    create_tables()
    connection = db_connection.get_connection()

    institution_id = connection.execute(
        """
        INSERT INTO institutions
        (institution_name, registration_number, status)
        VALUES (?, ?, ?)
        """,
        ("Test University", "MERKLE-001", "approved")
    ).lastrowid

    issuer_id = connection.execute(
        """
        INSERT INTO users
        (institution_id, username, password_hash, role)
        VALUES (?, ?, ?, ?)
        """,
        (institution_id, "merkle_issuer", "test_hash", "university_admin")
    ).lastrowid

    key_id = connection.execute(
        """
        INSERT INTO issuer_keys (issuer_id, public_key)
        VALUES (?, ?)
        """,
        (issuer_id, "test-public-key")
    ).lastrowid

    certificates = [
        ("CERT-001", "hash_one"),
        ("CERT-002", "hash_two"),
        ("CERT-003", "hash_three"),
    ]

    for certificate_id, certificate_hash in certificates:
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
                certificate_id,
                institution_id,
                issuer_id,
                key_id,
                b"test_encrypted_data",
                b"123456789012",
                certificate_hash,
                b"test_signature",
                "active"
            )
        )

        connection.execute(
            """
            INSERT INTO merkle_records (certificate_id, leaf_hash)
            VALUES (?, ?)
            """,
            (certificate_id, certificate_hash)
        )

    connection.commit()
    connection.close()


def test_checkpoint_creation(tmp_path, monkeypatch):
    setup_merkle_database(tmp_path, monkeypatch)

    checkpoint_id = create_merkle_checkpoint()

    assert isinstance(checkpoint_id, int)
    assert checkpoint_id > 0


def test_checkpoint_verification(tmp_path, monkeypatch):
    setup_merkle_database(tmp_path, monkeypatch)

    checkpoint_id = create_merkle_checkpoint()

    assert verify_merkle_checkpoint(checkpoint_id) is True


def test_changed_record_detected(tmp_path, monkeypatch):
    setup_merkle_database(tmp_path, monkeypatch)

    checkpoint_id = create_merkle_checkpoint()

    connection = db_connection.get_connection()
    connection.execute(
        """
        UPDATE merkle_records
        SET leaf_hash = ?
        WHERE certificate_id = ?
        """,
        ("modified_hash", "CERT-002")
    )
    connection.commit()
    connection.close()

    assert verify_merkle_checkpoint(checkpoint_id) is False


def test_unknown_checkpoint(tmp_path, monkeypatch):
    setup_merkle_database(tmp_path, monkeypatch)

    assert verify_merkle_checkpoint(9999) is False


def test_empty_merkle_database(tmp_path, monkeypatch):
    monkeypatch.setattr(
        db_connection,
        "DATABASE_PATH",
        tmp_path / "empty_merkle_test.db"
    )

    create_tables()

    with pytest.raises(ValueError, match="No certificate records"):
        create_merkle_checkpoint()
