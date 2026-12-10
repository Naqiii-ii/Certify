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
