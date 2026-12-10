from certify.database.connection import get_connection
from certify.database.schema import create_tables


def test_all_tables_created():
    create_tables()

    connection = get_connection()

    try:
        result = connection.execute("""
            SELECT name FROM sqlite_master
            WHERE type = 'table'
        """).fetchall()

        table_names = {row["name"] for row in result}

        expected_tables = {
            "institutions",
            "users",
            "issuer_keys",
            "certificates",
            "audit_logs",
            "merkle_records",
            "merkle_checkpoints",
            "fraud_alerts",
        }

        assert expected_tables.issubset(table_names)

    finally:
        connection.close()


def test_certificate_table_columns():
    create_tables()

    connection = get_connection()

    try:
        result = connection.execute(
            "PRAGMA table_info(certificates)"
        ).fetchall()

        columns = {row["name"] for row in result}

        assert "certificate_id" in columns
        assert "certificate_hash" in columns
        assert "digital_signature" in columns
        assert "encrypted_data" in columns
        assert "nonce" in columns
        assert "status" in columns

    finally:
        connection.close()


def test_database_indexes():
    create_tables()

    connection = get_connection()

    try:
        result = connection.execute("""
            SELECT name FROM sqlite_master
            WHERE type = 'index'
        """).fetchall()

        index_names = {row["name"] for row in result}

        assert "idx_users_institution" in index_names
        assert "idx_certificates_issuer" in index_names
        assert "idx_certificates_status" in index_names
        assert "idx_audit_user" in index_names

    finally:
        connection.close()
