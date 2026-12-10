from certify.database.connection import get_connection
from certify.security.merkle import generate_merkle_root


def create_merkle_checkpoint():
    """Save a Merkle root for the current certificate records."""

    connection = get_connection()

    try:
        records = connection.execute(
            """
            SELECT leaf_hash
            FROM merkle_records
            ORDER BY record_id
            """
        ).fetchall()

        if not records:
            raise ValueError("No certificate records available.")

        leaf_hashes = [record["leaf_hash"] for record in records]
        root_hash = generate_merkle_root(leaf_hashes)

        cursor = connection.execute(
            """
            INSERT INTO merkle_checkpoints (root_hash, record_count)
            VALUES (?, ?)
            """,
            (root_hash, len(leaf_hashes))
        )

        connection.commit()
        return cursor.lastrowid

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


def verify_merkle_checkpoint(checkpoint_id):
    """Check whether records still match a saved Merkle checkpoint."""

    connection = get_connection()

    try:
        checkpoint = connection.execute(
            """
            SELECT root_hash, record_count
            FROM merkle_checkpoints
            WHERE checkpoint_id = ?
            """,
            (checkpoint_id,)
        ).fetchone()

        if checkpoint is None:
            return False

        records = connection.execute(
            """
            SELECT leaf_hash
            FROM merkle_records
            ORDER BY record_id
            LIMIT ?
            """,
            (checkpoint["record_count"],)
        ).fetchall()

        if len(records) != checkpoint["record_count"]:
            return False

        leaf_hashes = [record["leaf_hash"] for record in records]
        current_root = generate_merkle_root(leaf_hashes)

        return current_root == checkpoint["root_hash"]

    finally:
        connection.close()
