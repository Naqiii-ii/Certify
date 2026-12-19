from certify.services.registration_service import register_user
from certify.services.email_auth_service import send_user_otp
from certify.services.email_otp_service import verify_email_otp


def register_user_with_email(
    username,
    email,
    password,
    institution_id=None,
    new_institution_name=None,
    new_registration_number=None
):
    """Create account first, then attempt registration email delivery."""

    user = register_user(
        username=username,
        email=email,
        password=password,
        institution_id=institution_id,
        new_institution_name=new_institution_name,
        new_registration_number=new_registration_number
    )

    result = {
        "user_id": user["user_id"],
        "email": user["email"],
        "role": user["role"],
        "institution_status": user["institution_status"],
        "challenge_id": None,
        "expires_in": None,
        "email_sent": False
    }

    try:
        challenge = send_user_otp(
            user_id=user["user_id"],
            purpose="registration"
        )

        result["challenge_id"] = challenge["challenge_id"]
        result["expires_in"] = challenge["expires_in"]
        result["email_sent"] = True

    except Exception:
        # Account remains unverified. The user can request another OTP.
        import logging
        logging.getLogger(__name__).exception(
            "Registration OTP email delivery failed."
        )

    return result


def verify_registration_email(challenge_id, otp):
    """Verify the registration email OTP."""
    return verify_email_otp(challenge_id, otp)


__all__ = [
    "register_user_with_email",
    "verify_registration_email"
]
