import json
import secrets
import string

from certify.database.connection import get_connection
from certify.security.hashing import calculate_hash
from certify.security.encryption import encrypt_data
from certify.security.signatures import sign_data
from certify.services.key_validation import validate_issuer_key_pair


def issue_certificate(
    certificate_data,
    institution_id,
    issuer_id,
    key_id,
    aes_key,
    private_key
):
    """Issue a certificate after validating issuer and cryptographic keys."""

    if not isinstance(certificate_data, dict) or not certificate_data:
        raise ValueError("Valid certificate data is required.")

    canonical_data = json.dumps(
        certificate_data,
        sort_keys=True,
        separators=(",", ":")
    ).encode("utf-8")

    certificate_hash = calculate_hash(canonical_data)

    connection = get_connection()

    try:
        institution = connection.execute(
            """
            SELECT status
            FROM institutions
            WHERE institution_id = ?
            """,
            (institution_id,)
        ).fetchone()

        if not institution or institution["status"] != "approved":
            raise PermissionError("Institution is not approved.")

        issuer = connection.execute(
            """
            SELECT role, is_active, institution_id
            FROM users
            WHERE user_id = ?
            """,
            (issuer_id,)
        ).fetchone()

        if (
            not issuer
            or issuer["role"] != "university_admin"
            or not issuer["is_active"]
            or issuer["institution_id"] != institution_id
        ):
            raise PermissionError("Invalid or inactive issuer.")

        key = connection.execute(
            """
            SELECT institution_id, key_status
            FROM issuer_keys
            WHERE key_id = ?
            """,
            (key_id,)
        ).fetchone()

        if (
            not key
            or key["institution_id"] != institution_id
            or key["key_status"] != "active"
        ):
            raise PermissionError("Invalid or inactive issuer key.")

        if not validate_issuer_key_pair(key_id, private_key):
            raise PermissionError("RSA key pair validation failed.")

        digital_signature = sign_data(
            private_key,
            certificate_hash.encode("ascii")
        )

        encrypted_data, nonce = encrypt_data(canonical_data, aes_key)

        # Generate a unique 6-character certificate ID.
        # Format: 2 uppercase letters + 4 digits.
        while True:
            certificate_id = (
                "".join(secrets.choice(string.ascii_uppercase) for _ in range(2))
                + "".join(secrets.choice(string.digits) for _ in range(4))
            )

            existing = connection.execute(
                "SELECT 1 FROM certificates WHERE certificate_id = ?",
                (certificate_id,)
            ).fetchone()

            if existing is None:
                break

        connection.execute(
            """
            INSERT INTO certificates (
                certificate_id,
                institution_id,
                issuer_id,
                key_id,
                encrypted_data,
                nonce,
                certificate_hash,
                digital_signature
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                certificate_id,
                institution_id,
                issuer_id,
                key_id,
                encrypted_data,
                nonce,
                certificate_hash,
                digital_signature
            )
        )

        connection.execute(
            """
            INSERT INTO merkle_records (certificate_id, leaf_hash)
            VALUES (?, ?)
            """,
            (certificate_id, certificate_hash)
        )

        connection.execute(
            """
            INSERT INTO audit_logs (user_id, action, details)
            VALUES (?, ?, ?)
            """,
            (
                issuer_id,
                "CERTIFICATE_ISSUED",
                f"Certificate ID: {certificate_id}"
            )
        )

        connection.commit()
        return certificate_id

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()
