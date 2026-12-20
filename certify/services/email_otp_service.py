import hashlib
import hmac
import os
import secrets
import time
import uuid
from pathlib import Path

from certify.config import STORAGE_DIR
from certify.database.connection import get_connection


OTP_LENGTH = 6
OTP_VALIDITY_SECONDS = 300
MAX_ATTEMPTS = 5


def _get_otp_secret():
    """Load or create a persistent secret for OTP hashing."""

    env_secret = os.environ.get("CERTIFY_OTP_SECRET")

    if env_secret:
        return env_secret.encode("utf-8")

    STORAGE_DIR.mkdir(parents=True, exist_ok=True)
    secret_path = STORAGE_DIR / "otp.secret"

    if not secret_path.exists():
        secret_path.write_text(
            secrets.token_hex(32),
            encoding="utf-8"
        )

    return secret_path.read_text(
        encoding="utf-8"
    ).strip().encode("utf-8")


def _hash_otp(challenge_id, otp):
    """Create an HMAC hash of the OTP."""

    message = f"{challenge_id}:{otp}".encode("utf-8")

    return hmac.new(
        _get_otp_secret(),
        message,
        hashlib.sha256
    ).hexdigest()


def create_email_otp(user_id, purpose):
    """Create a six-digit OTP for registration or login."""

    if purpose not in ("registration", "login"):
        raise ValueError("Invalid OTP purpose.")

    connection = get_connection()

    try:
        user = connection.execute(
            """
            SELECT email, email_verified, is_active,
                   EXISTS (
                       SELECT 1 FROM university_applications a
                       WHERE a.user_id = users.user_id
                         AND a.status = 'awaiting_verification'
                   ) AS awaiting_application
            FROM users
            WHERE user_id = ?
            """,
            (user_id,)
        ).fetchone()

        # University applicants stay inactive until the CEO approves, but
        # they must still be able to verify their email address.
        eligible = user and (
            user["is_active"]
            or (purpose == "registration" and user["awaiting_application"])
        )

        if not eligible:
            raise ValueError("Active user account required.")

        if not user["email"]:
            raise ValueError("User email address is required.")

        if purpose == "registration" and user["email_verified"]:
            raise ValueError("Email is already verified.")

        if purpose == "login" and not user["email_verified"]:
            raise ValueError("Email verification is required first.")

        challenge_id = str(uuid.uuid4())
        otp = f"{secrets.randbelow(10 ** OTP_LENGTH):06d}"
        otp_hash = _hash_otp(challenge_id, otp)
        expires_at = int(time.time()) + OTP_VALIDITY_SECONDS

        connection.execute(
            """
            UPDATE email_otps
            SET consumed_at = ?
            WHERE user_id = ?
              AND purpose = ?
              AND consumed_at IS NULL
            """,
            (int(time.time()), user_id, purpose)
        )

        connection.execute(
            """
            INSERT INTO email_otps (
                challenge_id,
                user_id,
                otp_hash,
                purpose,
                expires_at
            )
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                challenge_id,
                user_id,
                otp_hash,
                purpose,
                expires_at
            )
        )

        connection.commit()

        # The OTP is returned internally for the email delivery service.
        return {
            "challenge_id": challenge_id,
            "otp": otp,
            "email": user["email"],
            "expires_in": OTP_VALIDITY_SECONDS
        }

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


def verify_email_otp(challenge_id, otp, user_id=None, purpose=None):
    """Verify an OTP and prevent reuse or excessive attempts.

    When user_id or purpose is supplied, the challenge must belong to
    that user and purpose; otherwise verification fails without
    consuming an attempt.
    """

    if not isinstance(challenge_id, str) or not challenge_id:
        return False

    if not isinstance(otp, str) or len(otp) != OTP_LENGTH:
        return False

    if not otp.isdigit():
        return False

    connection = get_connection()

    try:
        record = connection.execute(
            """
            SELECT otp_id, user_id, otp_hash, purpose,
                   expires_at, attempts, consumed_at
            FROM email_otps
            WHERE challenge_id = ?
            """,
            (challenge_id,)
        ).fetchone()

        if record is None:
            return False

        if user_id is not None and record["user_id"] != user_id:
            return False

        if purpose is not None and record["purpose"] != purpose:
            return False

        if record["consumed_at"] is not None:
            return False

        if record["attempts"] >= MAX_ATTEMPTS:
            return False

        if int(time.time()) > record["expires_at"]:
            return False

        connection.execute(
            """
            UPDATE email_otps
            SET attempts = attempts + 1
            WHERE otp_id = ?
            """,
            (record["otp_id"],)
        )

        expected_hash = record["otp_hash"]
        supplied_hash = _hash_otp(challenge_id, otp)

        if not hmac.compare_digest(expected_hash, supplied_hash):
            connection.commit()
            return False

        now = int(time.time())

        connection.execute(
            """
            UPDATE email_otps
            SET consumed_at = ?
            WHERE otp_id = ?
            """,
            (now, record["otp_id"])
        )

        if record["purpose"] == "registration":
            connection.execute(
                """
                UPDATE users
                SET email_verified = 1
                WHERE user_id = ?
                """,
                (record["user_id"],)
            )

            # A verified applicant's university application is now
            # submitted for CEO review (same transaction).
            connection.execute(
                """
                UPDATE university_applications
                SET status = 'pending', submitted_at = CURRENT_TIMESTAMP
                WHERE user_id = ? AND status = 'awaiting_verification'
                """,
                (record["user_id"],)
            )

        connection.commit()
        return True

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()
