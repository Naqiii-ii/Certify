
from certify.database.connection import get_connection


def test_database_connection():
    connection = get_connection()

    assert connection is not None

    connection.close()


def test_database_row_factory():
    connection = get_connection()

    assert connection.row_factory is not None

    connection.close()


def test_foreign_keys_enabled():
    connection = get_connection()

    result = connection.execute(
        "PRAGMA foreign_keys"
    ).fetchone()

    assert result[0] == 1

    connection.close()
