import os
from pathlib import Path
from urllib.parse import quote

import qrcode

from certify.config import STORAGE_DIR
from certify.security.certificate_id import is_valid_certificate_id


QR_DIRECTORY = STORAGE_DIR / "qr_codes"


def generate_certificate_qr(certificate_id, base_url=None):
    """Generate a QR code containing the certificate verification URL."""

    if not isinstance(certificate_id, str):
        raise ValueError("Invalid Certificate ID.")

    certificate_id = certificate_id.strip()

    if not is_valid_certificate_id(certificate_id):
        raise ValueError("Invalid Certificate ID.")

    base_url = (
        base_url or os.getenv(
            "CERTIFY_PUBLIC_URL",
            "http://127.0.0.1:5000"
        )
    ).rstrip("/")

    verification_url = (
        f"{base_url}/verify/{quote(certificate_id.strip(), safe='')}"
    )

    QR_DIRECTORY.mkdir(parents=True, exist_ok=True)

    qr = qrcode.make(verification_url)

    file_path = QR_DIRECTORY / f"{quote(certificate_id.strip(), safe='')}.png"

    qr.save(file_path)

    return file_path


def read_qr_reference(certificate_id):
    """Validate and return a certificate reference."""

    if not isinstance(certificate_id, str):
        raise ValueError("Invalid Certificate ID.")

    certificate_id = certificate_id.strip()

    if not is_valid_certificate_id(certificate_id):
        raise ValueError("Invalid Certificate ID.")

    return certificate_id
