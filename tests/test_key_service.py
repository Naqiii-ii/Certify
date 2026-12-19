import pytest

import certify.database.connection as db_connection
import certify.services.key_service as key_service

from certify.database.schema import create_tables
from certify.security.encryption import generate_encryption_key
from certify.services.key_service import (
    generate_issuer_keys,
    load_issuer_private_key,
    revoke_issuer_key,
)


def setup_key_test(tmp_path, monkeypatch):
    monkeypatch.setattr(
        db_connection,
        "DATABASE_PATH",
        tmp_path / "key_test.db"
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
        ("Key Test University", "KEY-001")
    ).lastrowid

    issuer_id = connection.execute(
        """
        INSERT INTO users
        (institution_id, username, password_hash, role)
        VALUES (?, ?, ?, 'university_admin')
        """,
        (institution_id, "key_issuer", "test_hash")
    ).lastrowid

    admin_id = connection.execute(
        """
        INSERT INTO users
        (institution_id, username, password_hash, role)
        VALUES (?, ?, ?, 'ceo')
        """,
        (None, "key_admin", "test_hash")
    ).lastrowid

    connection.commit()
    connection.close()

    return issuer_id, admin_id, generate_encryption_key()


def test_generate_issuer_keys(tmp_path, monkeypatch):
    issuer_id, _, aes_key = setup_key_test(tmp_path, monkeypatch)

    result = generate_issuer_keys(issuer_id, aes_key)

    assert result["key_id"] > 0
    assert "BEGIN PUBLIC KEY" in result["public_key"]


def test_private_key_can_be_loaded(tmp_path, monkeypatch):
    issuer_id, _, aes_key = setup_key_test(tmp_path, monkeypatch)

    result = generate_issuer_keys(issuer_id, aes_key)

    private_key = load_issuer_private_key(
        result["key_id"],
        aes_key
    )

    assert private_key is not None


def test_wrong_encryption_key_is_rejected(tmp_path, monkeypatch):
    issuer_id, _, aes_key = setup_key_test(tmp_path, monkeypatch)

    result = generate_issuer_keys(issuer_id, aes_key)

    with pytest.raises(Exception):
        load_issuer_private_key(
            result["key_id"],
            generate_encryption_key()
        )


def test_issuer_can_revoke_own_key(tmp_path, monkeypatch):
    issuer_id, _, aes_key = setup_key_test(tmp_path, monkeypatch)

    result = generate_issuer_keys(issuer_id, aes_key)

    assert revoke_issuer_key(result["key_id"], issuer_id) is True

    with pytest.raises(PermissionError):
        load_issuer_private_key(result["key_id"], aes_key)


def test_admin_of_another_university_cannot_revoke_key(tmp_path, monkeypatch):
    issuer_id, _, aes_key = setup_key_test(tmp_path, monkeypatch)

    result = generate_issuer_keys(issuer_id, aes_key)

    connection = db_connection.get_connection()
    other_institution = connection.execute(
        "INSERT INTO institutions (institution_name, registration_number,"
        " status) VALUES ('Other University', 'KEY-002', 'approved')"
    ).lastrowid
    other_admin_id = connection.execute(
        """
        INSERT INTO users
        (institution_id, username, password_hash, role)
        VALUES (?, ?, ?, 'university_admin')
        """,
        (other_institution, "other_admin", "test_hash")
    ).lastrowid
    connection.commit()
    connection.close()

    with pytest.raises(PermissionError):
        revoke_issuer_key(result["key_id"], other_admin_id)


def test_colleague_at_same_university_can_revoke_key(tmp_path, monkeypatch):
    issuer_id, _, aes_key = setup_key_test(tmp_path, monkeypatch)

    result = generate_issuer_keys(issuer_id, aes_key)

    connection = db_connection.get_connection()
    colleague_id = connection.execute(
        """
        INSERT INTO users
        (institution_id, username, password_hash, role)
        SELECT institution_id, ?, ?, 'university_admin'
        FROM users WHERE user_id = ?
        """,
        ("colleague", "test_hash", issuer_id)
    ).lastrowid
    connection.commit()
    connection.close()

    assert revoke_issuer_key(result["key_id"], colleague_id) is True


def test_new_key_retires_previous_active_key(tmp_path, monkeypatch):
    issuer_id, _, aes_key = setup_key_test(tmp_path, monkeypatch)

    first = generate_issuer_keys(issuer_id, aes_key)
    second = generate_issuer_keys(issuer_id, aes_key)

    connection = db_connection.get_connection()
    statuses = {
        row["key_id"]: row["key_status"]
        for row in connection.execute(
            "SELECT key_id, key_status FROM issuer_keys"
        )
    }
    connection.close()

    assert statuses[first["key_id"]] == "retired"
    assert statuses[second["key_id"]] == "active"


def test_legacy_master_key_encrypted_private_key_still_loads(
        tmp_path, monkeypatch):
    """Keys written before HKDF separation must keep working."""
    from certify.config import KEY_STORAGE_DIR
    import certify.services.key_service as key_service
    from certify.security.encryption import encrypt_data
    from cryptography.hazmat.primitives import serialization

    issuer_id, _, aes_key = setup_key_test(tmp_path, monkeypatch)
    monkeypatch.setattr(key_service, "KEY_STORAGE_DIR", tmp_path / "keys")

    result = generate_issuer_keys(issuer_id, aes_key)
    new_key = load_issuer_private_key(result["key_id"], aes_key)

    pem = new_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    encrypted, nonce = encrypt_data(pem, aes_key)  # old format: raw master key
    (tmp_path / "keys" / f"issuer_{result['key_id']}.enc").write_bytes(
        nonce + encrypted
    )

    old_style = load_issuer_private_key(result["key_id"], aes_key)

    assert old_style.public_key().public_numbers() == (
        new_key.public_key().public_numbers()
    )


def test_inactive_institution_cannot_generate_keys(tmp_path, monkeypatch):
    issuer_id, _, aes_key = setup_key_test(tmp_path, monkeypatch)

    connection = db_connection.get_connection()
    connection.execute(
        """
        UPDATE institutions
        SET status = 'suspended'
        WHERE institution_id = (
            SELECT institution_id FROM users WHERE user_id = ?
        )
        """,
        (issuer_id,)
    )
    connection.commit()
    connection.close()

    with pytest.raises(PermissionError):
        generate_issuer_keys(issuer_id, aes_key)
