import pytest

from certify.services.qr_service import (
    generate_certificate_qr,
    read_qr_reference,
)


def test_qr_generation(tmp_path, monkeypatch):
    import certify.services.qr_service as qr_service

    monkeypatch.setattr(
        qr_service,
        "QR_DIRECTORY",
        tmp_path / "qr_codes"
    )

    file_path = generate_certificate_qr("ND3833")

    assert file_path.exists()
    assert file_path.suffix == ".png"


def test_qr_reference():
    certificate_id = "ND3833"
    assert read_qr_reference(certificate_id) == certificate_id


def test_empty_certificate_id():
    with pytest.raises(ValueError):
        generate_certificate_qr("")


def test_invalid_reference():
    with pytest.raises(ValueError):
        read_qr_reference("")


@pytest.mark.parametrize("invalid_id", [
    "CERTIFY-TEST-001",
    "nd3833",
    "ND383",
    "ND38330",
])
def test_invalid_certificate_id(invalid_id):
    with pytest.raises(ValueError):
        generate_certificate_qr(invalid_id)
