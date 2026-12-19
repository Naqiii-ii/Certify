from werkzeug.security import check_password_hash

from certify.database.connection import get_connection
from certify.services.email_auth_service import send_user_otp
from certify.services.email_otp_service import verify_email_otp


# Used to keep response time similar when the username does not exist.
_DUMMY_HASH = (
    "scrypt:32768:8:1$dummysalt$"
    "0000000000000000000000000000000000000000000000000000000000000000"
    "0000000000000000000000000000000000000000000000000000000000000000"
)


def authenticate_password(username, password):
    """Check first-factor credentials and account eligibility.

    Returns the user dictionary only when the password is correct, the
    account is active, the email is verified and (for university administrators and students)
    the institution is approved. Returns None otherwise, without saying
    which check failed.
    """

    if not isinstance(username, str) or not isinstance(password, str):
        return None

    connection = get_connection()

    try:
        user = connection.execute(
            """
            SELECT u.user_id, u.username, u.password_hash, u.role,
                   u.is_active, u.email, u.email_verified,
                   i.status AS institution_status
            FROM users u
            LEFT JOIN institutions i
                ON i.institution_id = u.institution_id
            WHERE u.username = ?
            """,
            (username.strip(),)
        ).fetchone()

    finally:
        connection.close()

    if user is None:
        try:
            check_password_hash(_DUMMY_HASH, password)
        except Exception:
            pass
        return None

    if not check_password_hash(user["password_hash"], password):
        return None

    if not user["is_active"]:
        return None

    if not user["email"] or not user["email_verified"]:
        return None

    if user["role"] == "university_admin" and (
        user["institution_status"] != "approved"
    ):
        return None

    # Students of a suspended university may still sign in to see their
    # own certificates; removed or unknown universities block access.
    if user["role"] == "student" and (
        user["institution_status"] not in ("approved", "suspended")
    ):
        return None

    return {
        "user_id": user["user_id"],
        "username": user["username"],
        "role": user["role"],
    }


def start_login_otp(user_id):
    """Send a login OTP to the user's verified email address."""
    return send_user_otp(user_id, purpose="login")


def complete_login(user_id, challenge_id, otp):
    """Verify the login OTP and return the user, or None on failure."""

    if not verify_email_otp(
        challenge_id,
        otp,
        user_id=user_id,
        purpose="login"
    ):
        return None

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
            return None

        connection.execute(
            """
            INSERT INTO audit_logs (user_id, action, details)
            VALUES (?, ?, ?)
            """,
            (
                user["user_id"],
                "USER_LOGIN_EMAIL_OTP",
                "User successfully logged in using password and email OTP."
            )
        )
        connection.commit()

        return {
            "user_id": user["user_id"],
            "username": user["username"],
            "role": user["role"],
        }

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()
