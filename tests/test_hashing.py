import hashlib
import pytest

from certify.security.hashing import calculate_hash, calculate_file_hash


def test_sha256_hash():
    data = "CERTIFY"

    assert calculate_hash(data) == hashlib.sha256(
        data.encode("utf-8")
    ).hexdigest()


def test_same_data_same_hash():
    assert calculate_hash("CERTIFY") == calculate_hash("CERTIFY")


def test_different_data_different_hash():
    assert calculate_hash("CERTIFY") != calculate_hash("CERTIFY2")


def test_file_hash(tmp_path):
    file_path = tmp_path / "certificate.txt"
    file_path.write_text("Digital Certificate", encoding="utf-8")

    expected = hashlib.sha256(
        b"Digital Certificate"
    ).hexdigest()

    assert calculate_file_hash(file_path) == expected


def test_invalid_input():
    with pytest.raises(TypeError):
        calculate_hash(12345)
