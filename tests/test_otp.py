import pyotp

from certify.security.otp import (
    generate_otp_secret,
    generate_otp_uri,
    verify_otp,
)


def test_secret_generation():
    secret = generate_otp_secret()

    assert isinstance(secret, str)
    assert len(secret) > 0


def test_otp_generation_and_verification():
    secret = generate_otp_secret()
    otp = pyotp.TOTP(secret).now()

    assert verify_otp(secret, otp) is True


def test_invalid_otp():
    secret = generate_otp_secret()

    assert verify_otp(secret, "000000") is False


def test_invalid_otp_format():
    secret = generate_otp_secret()

    assert verify_otp(secret, "123") is False


def test_provisioning_uri():
    secret = generate_otp_secret()
    uri = generate_otp_uri(secret, "naqeeb")

    assert uri.startswith("otpauth://totp/")
    assert "CERTIFY" in uri
