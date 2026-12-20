import time

from certify.database.connection import get_connection
from certify.services.email_otp_service import create_email_otp
from certify.services.email_otp_service import verify_email_otp
from certify.services.email_service import send_otp_email


MAX_OTP_EMAILS_PER_HOUR = 10


class OtpRateLimitError(ValueError):
    """Too many verification emails were requested for this account."""


def _check_email_budget(user_id):
    """Stop anyone from flooding a mailbox with verification codes."""

    connection = get_connection()

    try:
        sent = connection.execute(
            """
            SELECT COUNT(*) AS total
            FROM email_otps
            WHERE user_id = ?
              AND created_at > datetime('now', '-1 hour')
            """,
            (user_id,)
        ).fetchone()["total"]
    finally:
        connection.close()

    if sent >= MAX_OTP_EMAILS_PER_HOUR:
        raise OtpRateLimitError(
            "Too many verification codes were requested. "
            "Please try again in an hour."
        )


def send_user_otp(user_id, purpose="login"):
    """Generate an OTP and send it to the user's registered email."""

    _check_email_budget(user_id)

    challenge = create_email_otp(user_id, purpose)

    try:
        send_otp_email(
            recipient=challenge["email"],
            otp=challenge["otp"],
            purpose=purpose
        )

    except Exception:
        # Invalidate the challenge if email delivery fails.
        connection = get_connection()

        try:
            connection.execute(
                """
                UPDATE email_otps
                SET consumed_at = ?
                WHERE challenge_id = ?
                  AND consumed_at IS NULL
                """,
                (int(time.time()), challenge["challenge_id"])
            )
            connection.commit()
        finally:
            connection.close()

        raise

    return {
        "challenge_id": challenge["challenge_id"],
        "email": challenge["email"],
        "expires_in": challenge["expires_in"]
    }


__all__ = ["send_user_otp", "verify_email_otp", "OtpRateLimitError"]
