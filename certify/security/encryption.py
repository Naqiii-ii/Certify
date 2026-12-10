import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def generate_encryption_key():
    """Generate a secure 256-bit AES key."""
    return AESGCM.generate_key(bit_length=256)


def encrypt_data(data, key):
    """Encrypt data and return ciphertext with its nonce."""
    if not isinstance(data, bytes):
        raise TypeError("Data must be bytes.")

    nonce = os.urandom(12)
    aes = AESGCM(key)

    encrypted_data = aes.encrypt(nonce, data, None)

    return encrypted_data, nonce


def decrypt_data(encrypted_data, nonce, key):
    """Decrypt AES-GCM encrypted data."""
    aes = AESGCM(key)

    return aes.decrypt(nonce, encrypted_data, None)
