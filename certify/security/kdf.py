from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from certify.security.encryption import decrypt_data, encrypt_data


# One purpose per use of the master key, so a weakness in one place
# cannot be turned against another.
PURPOSE_CERTIFICATE_DATA = "certificate-data"
PURPOSE_PRIVATE_KEYS = "private-keys"
PURPOSE_PDF_STORAGE = "pdf-storage"
PURPOSE_QR_TOKENS = "qr-tokens"
PURPOSE_CLIENT_HASH = "client-hash"

_PURPOSES = {
    PURPOSE_CERTIFICATE_DATA,
    PURPOSE_PRIVATE_KEYS,
    PURPOSE_PDF_STORAGE,
    PURPOSE_QR_TOKENS,
    PURPOSE_CLIENT_HASH,
}


def derive_key(master_key, purpose):
    """Derive an independent 256-bit key for one purpose using HKDF."""

    if not isinstance(master_key, bytes) or len(master_key) != 32:
        raise ValueError("Master key must be 32 bytes.")

    if purpose not in _PURPOSES:
        raise ValueError("Unknown key purpose.")

    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b"certify/v2/" + purpose.encode("ascii"),
    ).derive(master_key)


def encrypt_for(master_key, purpose, data):
    """Encrypt with the purpose-specific key (new records)."""
    return encrypt_data(data, derive_key(master_key, purpose))


def decrypt_for(master_key, purpose, encrypted_data, nonce):
    """Decrypt a record, accepting records written before key separation.

    New records use the HKDF-derived key. Records created by earlier
    versions were encrypted directly with the master key, so that key is
    tried second. AES-GCM authentication makes the fallback safe.
    """

    try:
        return decrypt_data(
            encrypted_data, nonce, derive_key(master_key, purpose)
        )
    except InvalidTag:
        return decrypt_data(encrypted_data, nonce, master_key)
