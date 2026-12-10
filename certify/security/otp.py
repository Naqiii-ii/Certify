import pyotp


def generate_otp_secret():
    """Generate a unique secret for a user's OTP authentication."""
    return pyotp.random_base32()


def generate_otp_uri(secret, username):
    """Generate an authenticator-app setup URI."""
    totp = pyotp.TOTP(secret)

    return totp.provisioning_uri(
        name=username,
        issuer_name="CERTIFY"
    )


def verify_otp(secret, otp):
    """Verify the OTP submitted by the user."""
    if not isinstance(secret, str) or not isinstance(otp, str):
        return False

    if not otp.isdigit() or len(otp) != 6:
        return False

    try:
        return pyotp.TOTP(secret).verify(otp)
    except (ValueError, TypeError):
        return False
