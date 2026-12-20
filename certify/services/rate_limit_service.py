import time

from certify.database.connection import get_connection


def record_attempt(scope, key):
    connection = get_connection()

    try:
        connection.execute(
            "INSERT INTO auth_attempts (scope, key, created_at) VALUES (?, ?, ?)",
            (scope, key[:200], int(time.time()))
        )
        # Opportunistic cleanup keeps the table small.
        connection.execute(
            "DELETE FROM auth_attempts WHERE created_at < ?",
            (int(time.time()) - 86400,)
        )
        connection.commit()

    finally:
        connection.close()


def count_attempts(scope, key, window_seconds):
    connection = get_connection()

    try:
        return connection.execute(
            """
            SELECT COUNT(*) AS total
            FROM auth_attempts
            WHERE scope = ? AND key = ? AND created_at > ?
            """,
            (scope, key[:200], int(time.time()) - window_seconds)
        ).fetchone()["total"]

    finally:
        connection.close()


def is_limited(scope, key, limit, window_seconds):
    return count_attempts(scope, key, window_seconds) >= limit


def clear_attempts(scope, key):
    connection = get_connection()

    try:
        connection.execute(
            "DELETE FROM auth_attempts WHERE scope = ? AND key = ?",
            (scope, key[:200])
        )
        connection.commit()

    finally:
        connection.close()
