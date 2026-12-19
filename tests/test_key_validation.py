from certify.database.connection import get_connection
from certify.services.key_service import generate_issuer_keys, load_issuer_private_key
from certify.services.key_validation import validate_issuer_key_pair
from certify.security.encryption import generate_encryption_key
from certify.security.signatures import generate_key_pair
from certify.database.schema import create_tables

import certify.database.connection as db_connection
import certify.services.key_service as key_service


def setup_validation_test(tmp_path, monkeypatch):
    monkeypatch.setattr(
        db_connection,
        "DATABASE_PATH",
        tmp_path / "validation_test.db"
    )

    monkeypatch.setattr(
        key_service,
        "KEY_STORAGE_DIR",
        tmp_path / "keys"
    )

    create_tables()
    connection = db_connection.get_connection()

    institution_id = connection.execute(
        """
        INSERT INTO institutions
        (institution_name, registration_number, status)
        VALUES (?, ?, 'approved')
        """,
        ("Validation University", "VALIDATE-001")
    ).lastrowid

    issuer_id = connection.execute(
        """
        INSERT INTO users
        (institution_id, username, password_hash, role)
        VALUES (?, ?, ?, 'university_admin')
        """,
        (institution_id, "validation_issuer", "test_hash")
    ).lastrowid

    connection.commit()
    connection.close()

    return issuer_id, generate_encryption_key()


def test_matching_key_pair_is_valid(tmp_path, monkeypatch):
    issuer_id, aes_key = setup_validation_test(tmp_path, monkeypatch)

    result = generate_issuer_keys(issuer_id, aes_key)
    private_key = load_issuer_private_key(result["key_id"], aes_key)

    assert validate_issuer_key_pair(result["key_id"], private_key) is True


def test_different_private_key_is_rejected(tmp_path, monkeypatch):
    issuer_id, aes_key = setup_validation_test(tmp_path, monkeypatch)

    result = generate_issuer_keys(issuer_id, aes_key)
    different_private_key, _ = generate_key_pair()

    assert validate_issuer_key_pair(
        result["key_id"],
        different_private_key
    ) is False


def test_unknown_key_id_is_rejected(tmp_path, monkeypatch):
    setup_validation_test(tmp_path, monkeypatch)
    private_key, _ = generate_key_pair()

    assert validate_issuer_key_pair(99999, private_key) is False


def test_revoked_key_is_rejected(tmp_path, monkeypatch):
    issuer_id, aes_key = setup_validation_test(tmp_path, monkeypatch)

    result = generate_issuer_keys(issuer_id, aes_key)
    private_key = load_issuer_private_key(result["key_id"], aes_key)

    connection = db_connection.get_connection()
    connection.execute(
        "UPDATE issuer_keys SET key_status = 'revoked' WHERE key_id = ?",
        (result["key_id"],)
    )
    connection.commit()
    connection.close()

    assert validate_issuer_key_pair(result["key_id"], private_key) is False
