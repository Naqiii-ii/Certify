from werkzeug.security import check_password_hash

from certify.database.connection import get_connection
from certify.security.encryption import encrypt_data, decrypt_data
from certify.security.otp import (
    generate_otp_secret,
    generate_otp_uri,
    verify_otp,
)


def setup_user_mfa(user_id, aes_key):
    """Generate and securely store a user's OTP secret."""

    secret = generate_otp_secret()
    encrypted_secret, nonce = encrypt_data(secret.encode("utf-8"), aes_key)

    # Store nonce together with encrypted secret.
    stored_secret = nonce + encrypted_secret

    connection = get_connection()

    try:
        user = connection.execute(
            "SELECT user_id FROM users WHERE user_id = ?",
            (user_id,)
        ).fetchone()

        if user is None:
            raise ValueError("User not found.")

        connection.execute(
            "UPDATE users SET otp_secret_enc = ? WHERE user_id = ?",
            (stored_secret, user_id)
        )

        connection.commit()

        return {
            "secret": secret,
            "provisioning_uri": generate_otp_uri(
                secret,
                f"CERTIFY User {user_id}"
            )
        }

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


def authenticate_with_mfa(username, password, otp, aes_key):
    """Authenticate a user using password and OTP."""

    if not all(isinstance(value, str) for value in (username, password, otp)):
        return None

    connection = get_connection()

    try:
        user = connection.execute(
            """
            SELECT user_id, username, password_hash, role,
                   is_active, otp_secret_enc
            FROM users
            WHERE username = ?
            """,
            (username.strip(),)
        ).fetchone()

        if user is None or not user["is_active"]:
            return None

        if not check_password_hash(user["password_hash"], password):
            return None

        stored_secret = user["otp_secret_enc"]

        # Reject login if MFA has not been configured.
        if not stored_secret or len(stored_secret) <= 12:
            return None

        try:
            nonce = stored_secret[:12]
            encrypted_secret = stored_secret[12:]

            secret = decrypt_data(
                encrypted_secret,
                nonce,
                aes_key
            ).decode("utf-8")

        except Exception:
            return None

        if not verify_otp(secret, otp):
            return None

        connection.execute(
            """
            INSERT INTO audit_logs (user_id, action, details)
            VALUES (?, ?, ?)
            """,
            (
                user["user_id"],
                "USER_LOGIN_MFA",
                "User successfully logged in using password and OTP."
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
