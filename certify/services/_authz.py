"""Shared helpers: DB-derived actor lookup and in-transaction audit rows."""

from certify.database.connection import get_connection


def begin(connection):
    connection.execute("BEGIN IMMEDIATE")


def load_actor(connection, actor_id, *roles):
    """Return the ACTIVE actor row (role read from the database) or raise."""

    actor = connection.execute(
        """
        SELECT u.user_id, u.role, u.institution_id, u.can_manage_admins,
               i.status AS institution_status
        FROM users u
        LEFT JOIN institutions i ON i.institution_id = u.institution_id
        WHERE u.user_id = ? AND u.is_active = 1 AND u.removed_at IS NULL
        """,
        (actor_id,),
    ).fetchone()

    if actor is None or actor["role"] not in roles:
        raise PermissionError("You are not allowed to perform this action.")

    if actor["role"] == "university_admin" \
            and actor["institution_status"] != "approved":
        raise PermissionError("Your university is not active.")

    return actor


def audit(connection, actor_id, action, details, institution_id=None):
    connection.execute(
        "INSERT INTO audit_logs (user_id, action, details, institution_id) "
        "VALUES (?, ?, ?, ?)",
        (actor_id, action, details, institution_id),
    )


def finish(connection, ok):
    if ok:
        connection.commit()
    elif connection.in_transaction:
        connection.rollback()
    connection.close()


__all__ = ["begin", "load_actor", "audit", "finish", "get_connection"]
