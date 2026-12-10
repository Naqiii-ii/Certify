from werkzeug.security import check_password_hash

from certify.database.connection import get_connection


def authenticate_user(username, password):
    """Verify login credentials and return the authenticated user's details."""

    if not isinstance(username, str) or not isinstance(password, str):
        return None

    if not username.strip() or not password:
        return None

    connection = get_connection()

    try:
        user = connection.execute(
            """
            SELECT user_id, username, password_hash, role, is_active
            FROM users
            WHERE username = ?
            """,
            (username.strip(),)
        ).fetchone()

        # Return the same result for unknown users and incorrect passwords.
        if user is None:
            return None

        if not user["is_active"]:
            return None

        if not check_password_hash(user["password_hash"], password):
            return None

        connection.execute(
            """
            INSERT INTO audit_logs (user_id, action, details)
            VALUES (?, ?, ?)
            """,
            (
                user["user_id"],
                "USER_LOGIN",
                "User successfully logged in."
            )
        )

        connection.commit()

        return {
            "user_id": user["user_id"],
            "username": user["username"],
            "role": user["role"]
        }

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()
