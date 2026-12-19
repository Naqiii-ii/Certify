from certify.database.connection import get_connection


VALID_ROLES = ("ceo", "university_admin", "student")


def check_permission(user_id, allowed_roles):
    """Check whether an active user has an allowed role."""

    if not isinstance(allowed_roles, (list, tuple, set)):
        raise TypeError("Allowed roles must be a list, tuple or set.")

    if not allowed_roles:
        raise ValueError("At least one role is required.")

    if any(role not in VALID_ROLES for role in allowed_roles):
        raise ValueError("Invalid role provided.")

    connection = get_connection()

    try:
        user = connection.execute(
            """
            SELECT user_id, username, role, is_active
            FROM users
            WHERE user_id = ?
            """,
            (user_id,)
        ).fetchone()

        if user is None or not user["is_active"]:
            return False

        return user["role"] in allowed_roles

    finally:
        connection.close()


def require_permission(user_id, allowed_roles):
    """Reject the action if the user lacks permission."""

    if not check_permission(user_id, allowed_roles):
        raise PermissionError("You are not authorized to perform this action.")

    return True
