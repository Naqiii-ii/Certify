
import sqlite3

from certify.config import DATABASE_PATH, create_storage_directories


def get_connection():
    """Create and return a SQLite database connection."""
    create_storage_directories()

    connection = sqlite3.connect(DATABASE_PATH)
    connection.row_factory = sqlite3.Row

    # Enforce foreign key constraints
    connection.execute("PRAGMA foreign_keys = ON")

    return connection
