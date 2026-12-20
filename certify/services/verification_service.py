import json

from cryptography.hazmat.primitives import serialization

from certify.database.connection import get_connection
from certify.security.encryption import decrypt_data
from certify.security.certificate_id import is_valid_certificate_id
from certify.security.hashing import calculate_hash
from certify.security.signatures import verify_signature


def verify_certificate(certificate_id, aes_key):
    """Verify certificate integrity, signature and current status."""

    # Accept only two uppercase letters followed by four digits.
    if not isinstance(certificate_id, str):
        return {"status": "Not Found"}

    if not is_valid_certificate_id(certificate_id):
        return {"status": "Not Found"}

    connection = get_connection()

    try:
        record = connection.execute(
            """
            SELECT c.*, i.status AS institution_status,
                   k.public_key, k.key_status
            FROM certificates c
            JOIN institutions i
                ON c.institution_id = i.institution_id
            JOIN issuer_keys k
                ON c.key_id = k.key_id
            WHERE c.certificate_id = ?
            """,
            (certificate_id,)
        ).fetchone()

        if record is None:
            return {"status": "Not Found"}

        # Decrypt certificate information.
        try:
            certificate_bytes = decrypt_data(
                record["encrypted_data"],
                record["nonce"],
                aes_key
            )
        except Exception:
            return {"status": "Invalid / Tampered"}

        # Recalculate SHA-256 fingerprint.
        calculated_hash = calculate_hash(certificate_bytes)

        if calculated_hash != record["certificate_hash"]:
            return {"status": "Invalid / Tampered"}

        # Load issuer's public key.
        try:
            public_key = serialization.load_pem_public_key(
                record["public_key"].encode("utf-8")
            )
        except Exception:
            return {"status": "Invalid / Tampered"}

        # Verify RSA digital signature.
        signature_valid = verify_signature(
            public_key,
            calculated_hash.encode("ascii"),
            record["digital_signature"]
        )

        if not signature_valid:
            return {"status": "Invalid / Tampered"}

        # Check issuer and institution authorization.
        if (
            record["institution_status"] != "approved"
            or record["key_status"] not in ("active", "retired")
        ):
            return {"status": "Invalid / Tampered"}

        # Check certificate revocation.
        if record["status"] == "revoked":
            return {"status": "Revoked"}

        return {
            "status": "Verified",
            "certificate": json.loads(certificate_bytes.decode("utf-8"))
        }

    finally:
        connection.close()
