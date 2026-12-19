import time

from certify.database.connection import get_connection
from certify.services.email_otp_service import create_email_otp
from certify.services.email_otp_service import verify_email_otp
from certify.services.email_service import send_otp_email


def send_user_otp(user_id, purpose="login"):
    """Generate an OTP and send it to the user's registered email."""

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


__all__ = ["send_user_otp", "verify_email_otp"]
