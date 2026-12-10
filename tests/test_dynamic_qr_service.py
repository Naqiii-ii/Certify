import pytest

from certify.services.dynamic_qr_service import (
    generate_dynamic_token,
    verify_dynamic_token,
    generate_dynamic_qr_image,
)


def test_dynamic_token_verification():
    token = generate_dynamic_token("ND3833")
    assert verify_dynamic_token(token) == "ND3833"


def test_modified_token_is_rejected():
    token = generate_dynamic_token("ND3833")
    modified = token[:-1] + ("0" if token[-1] != "0" else "1")
    assert verify_dynamic_token(modified) is None


def test_invalid_token_is_rejected():
    assert verify_dynamic_token("invalid.token.value") is None


def test_dynamic_qr_image_generation():
    image = generate_dynamic_qr_image("ND3833")
    assert image.read(8) == b"\x89PNG\r\n\x1a\n"


@pytest.mark.parametrize("invalid_id", [
    "CERT-001",
    "nd3833",
    "ND383",
    "ND38330",
])
def test_invalid_certificate_id_rejected(invalid_id):
    with pytest.raises(ValueError):
        generate_dynamic_token(invalid_id)
