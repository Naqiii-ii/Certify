
from certify.config import (
    APP_NAME,
    APP_VERSION,
    DATABASE_PATH,
    STORAGE_DIR,
    create_storage_directories,
)


def test_application_configuration():
    assert APP_NAME == "CERTIFY"
    assert APP_VERSION == "1.0.0"


def test_storage_directories():
    create_storage_directories()

    assert STORAGE_DIR.exists()
    assert DATABASE_PATH.parent.exists()


def test_database_path():
    assert DATABASE_PATH.name == "certify.db"
