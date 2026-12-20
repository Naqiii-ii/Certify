"""Read-only certificate listings, scoped by the actor's database role."""

from certify.database.connection import get_connection


def list_certificates(actor_id, institution_id=None, limit=200):
    """CEO: all (optional university filter). University admin: own only."""

    limit = max(1, min(int(limit), 500))
    connection = get_connection()

    try:
        actor = connection.execute(
            "SELECT role, institution_id FROM users "
            "WHERE user_id = ? AND is_active = 1 AND removed_at IS NULL",
            (actor_id,)
        ).fetchone()

        if actor is None or actor["role"] not in ("ceo", "university_admin"):
            raise PermissionError("You cannot view certificates.")

        if actor["role"] == "university_admin":
            institution_id = actor["institution_id"]

        sql = """
            SELECT c.certificate_id, c.status, c.issued_at, c.revoked_at,
                   c.revocation_reason, c.format_version,
                   c.institution_id, i.institution_name,
                   s.full_name AS student_name,
                   s.student_number AS student_number
            FROM certificates c
            JOIN institutions i ON i.institution_id = c.institution_id
            LEFT JOIN students s ON s.student_id = c.student_id
            WHERE 1 = 1
        """
        parameters = []

        if institution_id is not None:
            sql += " AND c.institution_id = ?"
            parameters.append(institution_id)

        sql += " ORDER BY c.issued_at DESC, c.certificate_id LIMIT ?"
        parameters.append(limit)

        return [dict(r) for r in connection.execute(sql, parameters)]

    finally:
        connection.close()
