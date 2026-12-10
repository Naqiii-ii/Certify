from certify.database.connection import get_connection


def revoke_certificate(certificate_id, actor_id, reason):
    """Revoke a certificate with proper role authorization."""

    if not isinstance(reason, str) or not reason.strip():
        raise ValueError("A revocation reason is required.")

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
            raise PermissionError("User is not authorized.")

        certificate = connection.execute(
            """
            SELECT issuer_id, status
            FROM certificates
            WHERE certificate_id = ?
            """,
            (certificate_id,)
        ).fetchone()

        if not certificate:
            raise ValueError("Certificate not found.")

        # Only administrators or the original issuer may revoke.
        if actor["role"] != "admin" and not (
            actor["role"] == "issuer"
            and actor_id == certificate["issuer_id"]
        ):
            raise PermissionError("You cannot revoke this certificate.")

        if certificate["status"] == "revoked":
            raise ValueError("Certificate is already revoked.")

        connection.execute(
            """
            UPDATE certificates
            SET status = 'revoked',
                revoked_at = CURRENT_TIMESTAMP,
                revocation_reason = ?
            WHERE certificate_id = ?
            """,
            (reason.strip(), certificate_id)
        )

        connection.execute(
            """
            INSERT INTO audit_logs (user_id, action, details)
            VALUES (?, ?, ?)
            """,
            (
                actor_id,
                "CERTIFICATE_REVOKED",
                f"Certificate ID: {certificate_id}; Reason: {reason.strip()}"
            )
        )

        connection.commit()
        return True

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()
