from cryptography.hazmat.primitives import serialization

from certify.database.connection import get_connection


def validate_issuer_key_pair(key_id, private_key):
    """Check whether a private key matches the registered public key."""

    connection = get_connection()

    try:
        record = connection.execute(
            """
            SELECT public_key, key_status
            FROM issuer_keys
            WHERE key_id = ?
            """,
            (key_id,)
        ).fetchone()

        if record is None:
            return False

        if record["key_status"] != "active":
            return False

        stored_public_key = serialization.load_pem_public_key(
            record["public_key"].encode("utf-8")
        )

        private_public_key = private_key.public_key()

        return (
            stored_public_key.public_numbers()
            == private_public_key.public_numbers()
        )

    except (ValueError, TypeError, AttributeError):
        return False

    finally:
        connection.close()
