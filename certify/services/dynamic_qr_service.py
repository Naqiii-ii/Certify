import base64
import binascii
import hashlib
import hmac
import time
from io import BytesIO

import qrcode

from certify.security.certificate_id import is_valid_certificate_id
from certify.security.kdf import PURPOSE_QR_TOKENS, derive_key
from certify.security.master_key import get_master_key


QR_INTERVAL_SECONDS = 30


def generate_dynamic_token(certificate_id):
    if not isinstance(certificate_id, str):
        raise ValueError("Invalid Certificate ID.")

    certificate_id = certificate_id.strip()

    if not is_valid_certificate_id(certificate_id):
        raise ValueError("Invalid Certificate ID.")

    encoded_id = base64.urlsafe_b64encode(
        certificate_id.encode("utf-8")
    ).decode("ascii").rstrip("=")

    time_slot = str(int(time.time()) // QR_INTERVAL_SECONDS)
    message = f"{encoded_id}.{time_slot}".encode("utf-8")

    signature = hmac.new(
        derive_key(get_master_key(), PURPOSE_QR_TOKENS),
        message,
        hashlib.sha256
    ).hexdigest()

    return f"{encoded_id}.{time_slot}.{signature}"


def verify_dynamic_token(token):
    if not isinstance(token, str):
        return None

    try:
        encoded_id, time_slot, signature = token.split(".")
        current_slot = int(time.time()) // QR_INTERVAL_SECONDS

        if int(time_slot) != current_slot:
            return None

        message = f"{encoded_id}.{time_slot}".encode("utf-8")

        expected_signature = hmac.new(
            derive_key(get_master_key(), PURPOSE_QR_TOKENS),
            message,
            hashlib.sha256
        ).hexdigest()

        if not hmac.compare_digest(signature, expected_signature):
            return None

        padded_id = encoded_id + "=" * (-len(encoded_id) % 4)

        certificate_id = base64.urlsafe_b64decode(
            padded_id
        ).decode("utf-8")

        return certificate_id if is_valid_certificate_id(certificate_id) else None

    except (ValueError, TypeError, UnicodeDecodeError, binascii.Error):
        return None


def generate_dynamic_qr_image(certificate_id, base_url="http://127.0.0.1:5000"):
    token = generate_dynamic_token(certificate_id)

    verification_url = (
        f"{base_url.rstrip('/')}/verify-qr/{token}"
    )

    image = qrcode.make(verification_url)
    output = BytesIO()
    image.save(output, format="PNG")
    output.seek(0)

    return output

