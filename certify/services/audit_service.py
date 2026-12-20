from certify.database.connection import get_connection


def record_audit_event(user_id, action, details):
    """Save an activity in the security audit log."""

    if not isinstance(action, str) or not action.strip():
        raise ValueError("Action is required.")

    if not isinstance(details, str) or not details.strip():
        raise ValueError("Details are required.")

    connection = get_connection()

    try:
        cursor = connection.execute(
            """
            INSERT INTO audit_logs (user_id, action, details)
            VALUES (?, ?, ?)
            """,
            (user_id, action.strip(), details.strip())
        )

        connection.commit()
        return cursor.lastrowid

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


def get_audit_logs(user_id=None, action=None):
    """Retrieve audit logs with optional filters."""

    connection = get_connection()

    try:
        query = """
            SELECT log_id, user_id, action, details, timestamp
            FROM audit_logs
            WHERE 1 = 1
        """
        parameters = []

        if user_id is not None:
            query += " AND user_id = ?"
            parameters.append(user_id)

        if action is not None:
            query += " AND action = ?"
            parameters.append(action)

        query += " ORDER BY timestamp DESC, log_id DESC"

        records = connection.execute(
            query,
            parameters
        ).fetchall()

        return [dict(record) for record in records]

    finally:
        connection.close()


def list_audit_logs(actor_id, institution_id=None, action=None,
                    limit=100, offset=0):
    """Role-scoped audit listing.

    CEO: platform-wide (optionally filtered by university).
    University admin: ALWAYS limited to their own university, whatever
    filter was supplied. Anyone else: PermissionError.
    """

    limit = max(1, min(int(limit), 500))
    offset = max(0, int(offset))

    connection = get_connection()

    try:
        actor = connection.execute(
            "SELECT role, institution_id FROM users "
            "WHERE user_id = ? AND is_active = 1 AND removed_at IS NULL",
            (actor_id,)
        ).fetchone()

        if actor is None or actor["role"] not in ("ceo", "university_admin"):
            raise PermissionError("You cannot view audit logs.")

        if actor["role"] == "university_admin":
            institution_id = actor["institution_id"]

        sql = """
            SELECT l.log_id, l.timestamp, l.action, l.details,
                   l.institution_id, u.username AS actor,
                   i.institution_name
            FROM audit_logs l
            LEFT JOIN users u ON u.user_id = l.user_id
            LEFT JOIN institutions i ON i.institution_id = l.institution_id
            WHERE 1 = 1
        """
        parameters = []

        if institution_id is not None:
            sql += " AND l.institution_id = ?"
            parameters.append(institution_id)

        if action:
            sql += " AND l.action = ?"
            parameters.append(action)

        sql += " ORDER BY l.timestamp DESC, l.log_id DESC LIMIT ? OFFSET ?"
        parameters += [limit, offset]

        return [dict(r) for r in connection.execute(sql, parameters)]

    finally:
        connection.close()
