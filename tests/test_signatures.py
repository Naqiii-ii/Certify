from certify.security.signatures import (
    generate_key_pair,
    sign_data,
    verify_signature,
)


def test_key_generation():
    private_key, public_key = generate_key_pair()

    assert private_key is not None
    assert public_key is not None


def test_valid_signature():
    private_key, public_key = generate_key_pair()
    data = b"CERTIFY Digital Certificate"

    signature = sign_data(private_key, data)

    assert verify_signature(public_key, data, signature) is True


def test_modified_data_fails():
    private_key, public_key = generate_key_pair()

    signature = sign_data(private_key, b"Original certificate")

    assert verify_signature(
        public_key,
        b"Modified certificate",
        signature
    ) is False


def test_wrong_public_key_fails():
    private_key, _ = generate_key_pair()
    _, another_public_key = generate_key_pair()

    data = b"CERTIFY certificate"
    signature = sign_data(private_key, data)

    assert verify_signature(
        another_public_key,
        data,
        signature
    ) is False


def test_signature_is_bytes():
    private_key, _ = generate_key_pair()

    signature = sign_data(private_key, b"Test data")

    assert isinstance(signature, bytes)
