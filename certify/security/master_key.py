from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from certify.config import STORAGE_DIR


MASTER_KEY_PATH = STORAGE_DIR / "master.key"


def get_master_key():
    """Load the existing application key or create it for first-time use."""

    STORAGE_DIR.mkdir(parents=True, exist_ok=True)

    if MASTER_KEY_PATH.exists():
        key = MASTER_KEY_PATH.read_bytes()

        if len(key) != 32:
            raise RuntimeError("Invalid application master key.")

        return key

    key = AESGCM.generate_key(bit_length=256)
    MASTER_KEY_PATH.write_bytes(key)

    return key
