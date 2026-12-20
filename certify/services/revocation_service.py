from certify.database.connection import get_connection


def revoke_certificate(certificate_id, actor_id, reason):
    """Revoke a certificate with proper role authorization."""

    if not isinstance(reason, str) or not reason.strip():
        raise ValueError("A revocation reason is required.")

    connection = get_connection()

    try:
        actor = connection.execute(
            """
            SELECT u.role, u.is_active, u.institution_id,
                   i.status AS institution_status
            FROM users u
            LEFT JOIN institutions i ON i.institution_id = u.institution_id
            WHERE u.user_id = ?
            """,
            (actor_id,)
        ).fetchone()

        if not actor or not actor["is_active"]:
            raise PermissionError("User is not authorized.")

        certificate = connection.execute(
            """
            SELECT institution_id, status
            FROM certificates
            WHERE certificate_id = ?
            """,
            (certificate_id,)
        ).fetchone()

        if not certificate:
            raise ValueError("Certificate not found.")

        # The CEO may revoke any certificate. A university administrator
        # may revoke only certificates of their own (approved) university.
        if actor["role"] != "ceo" and not (
            actor["role"] == "university_admin"
            and actor["institution_status"] == "approved"
            and actor["institution_id"] == certificate["institution_id"]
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
            INSERT INTO audit_logs (user_id, action, details, institution_id)
            VALUES (?, ?, ?, ?)
            """,
            (
                actor_id,
                "CERTIFICATE_REVOKED",
                f"Certificate ID: {certificate_id}; Reason: {reason.strip()}",
                certificate["institution_id"]
            )
        )

        connection.commit()
        return True

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()
