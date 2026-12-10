import pytest

from cryptography.exceptions import InvalidTag

from certify.security.encryption import (
    generate_encryption_key,
    encrypt_data,
    decrypt_data,
)


def test_key_generation():
    key = generate_encryption_key()

    assert len(key) == 32


def test_encryption_and_decryption():
    key = generate_encryption_key()
    original_data = b"Naqeeb Ali - CERTIFY Project"

    encrypted_data, nonce = encrypt_data(original_data, key)
    decrypted_data = decrypt_data(encrypted_data, nonce, key)

    assert decrypted_data == original_data
    assert encrypted_data != original_data


def test_nonce_length():
    key = generate_encryption_key()

    _, nonce = encrypt_data(b"Test data", key)

    assert len(nonce) == 12


def test_wrong_key_fails():
    key_one = generate_encryption_key()
    key_two = generate_encryption_key()

    encrypted_data, nonce = encrypt_data(b"Secret data", key_one)

    with pytest.raises(InvalidTag):
        decrypt_data(encrypted_data, nonce, key_two)


def test_modified_ciphertext_fails():
    key = generate_encryption_key()

    encrypted_data, nonce = encrypt_data(b"Secret data", key)

    modified_data = bytearray(encrypted_data)
    modified_data[0] ^= 1

    with pytest.raises(InvalidTag):
        decrypt_data(bytes(modified_data), nonce, key)
