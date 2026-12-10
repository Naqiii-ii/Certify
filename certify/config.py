
from pathlib import Path

# Project directories
BASE_DIR = Path(__file__).resolve().parent.parent
STORAGE_DIR = BASE_DIR / "storage"

# Database configuration
DATABASE_PATH = STORAGE_DIR / "certify.db"

# Application configuration
APP_NAME = "CERTIFY"
APP_VERSION = "1.0.0"
DEBUG = False

# Cryptographic configuration
HASH_ALGORITHM = "SHA-256"
AES_KEY_SIZE = 32  # 256 bits
RSA_KEY_SIZE = 3072

# OTP configuration
OTP_LENGTH = 6
OTP_VALIDITY_SECONDS = 30

# Storage configuration
ENCRYPTED_STORAGE_DIR = STORAGE_DIR / "encrypted"
KEY_STORAGE_DIR = STORAGE_DIR / "keys"


def create_storage_directories():
    """Create required storage directories if they do not exist."""
    STORAGE_DIR.mkdir(parents=True, exist_ok=True)
    ENCRYPTED_STORAGE_DIR.mkdir(parents=True, exist_ok=True)
    KEY_STORAGE_DIR.mkdir(parents=True, exist_ok=True)
