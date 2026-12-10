from pathlib import Path

from cryptography.hazmat.primitives import serialization

from certify.config import KEY_STORAGE_DIR
from certify.database.connection import get_connection
from certify.security.encryption import encrypt_data, decrypt_data
from certify.security.signatures import generate_key_pair


def generate_issuer_keys(issuer_id, aes_key):
    """Generate RSA keys and securely store the issuer's private key."""

    connection = get_connection()

    try:
        issuer = connection.execute(
            """
            SELECT u.user_id, u.role, u.is_active, i.status
            FROM users u
            JOIN institutions i ON u.institution_id = i.institution_id
            WHERE u.user_id = ?
            """,
            (issuer_id,)
        ).fetchone()

        if not issuer or issuer["role"] != "issuer" or not issuer["is_active"]:
            raise PermissionError("Active issuer account required.")

        if issuer["status"] != "approved":
            raise PermissionError("Institution is not approved.")

        private_key, public_key = generate_key_pair()

        public_pem = public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        ).decode("utf-8")

        private_pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        )

        encrypted_private, nonce = encrypt_data(private_pem, aes_key)

        KEY_STORAGE_DIR.mkdir(parents=True, exist_ok=True)

        cursor = connection.execute(
            """
            INSERT INTO issuer_keys (issuer_id, public_key, key_status)
            VALUES (?, ?, 'active')
            """,
            (issuer_id, public_pem)
        )

        key_id = cursor.lastrowid

        private_key_path = KEY_STORAGE_DIR / f"issuer_{key_id}.enc"
        private_key_path.write_bytes(nonce + encrypted_private)

        connection.commit()

        return {
            "key_id": key_id,
            "public_key": public_pem
        }

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


def load_issuer_private_key(key_id, aes_key):
    """Load and decrypt an issuer's private key."""

    connection = get_connection()

    try:
        record = connection.execute(
            """
            SELECT key_status
            FROM issuer_keys
            WHERE key_id = ?
            """,
            (key_id,)
        ).fetchone()

        if record is None:
            raise ValueError("Issuer key not found.")

        if record["key_status"] != "active":
            raise PermissionError("Issuer key has been revoked.")

        private_key_path = KEY_STORAGE_DIR / f"issuer_{key_id}.enc"

        if not private_key_path.exists():
            raise FileNotFoundError("Encrypted private key file not found.")

        stored_data = private_key_path.read_bytes()

        nonce = stored_data[:12]
        encrypted_private = stored_data[12:]

        private_pem = decrypt_data(
            encrypted_private,
            nonce,
            aes_key
        )

        return serialization.load_pem_private_key(
            private_pem,
            password=None
        )

    finally:
        connection.close()


def revoke_issuer_key(key_id, actor_id):
    """Allow an administrator or the key's issuer to revoke an active key."""

    connection = get_connection()

    try:
        actor = connection.execute(
            """
            SELECT role, is_active
            FROM users
            WHERE user_id = ?
            """,
            (actor_id,)
        ).fetchone()

        if not actor or not actor["is_active"]:
            raise PermissionError("Active user account required.")

        key = connection.execute(
            """
            SELECT issuer_id, key_status
            FROM issuer_keys
            WHERE key_id = ?
            """,
            (key_id,)
        ).fetchone()

        if key is None:
            raise ValueError("Issuer key not found.")

        if actor["role"] != "admin" and not (
            actor["role"] == "issuer"
            and actor_id == key["issuer_id"]
        ):
            raise PermissionError("You cannot revoke this key.")

        if key["key_status"] == "revoked":
            raise ValueError("Key is already revoked.")

        connection.execute(
            """
            UPDATE issuer_keys
            SET key_status = 'revoked'
            WHERE key_id = ?
            """,
            (key_id,)
        )

        connection.execute(
            """
            INSERT INTO audit_logs (user_id, action, details)
            VALUES (?, ?, ?)
            """,
            (
                actor_id,
                "ISSUER_KEY_REVOKED",
                f"Issuer key ID: {key_id}"
            )
        )

        connection.commit()
        return True

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()
