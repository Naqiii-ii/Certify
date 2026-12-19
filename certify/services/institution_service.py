from certify.database.connection import get_connection


def register_institution(institution_name, registration_number):
    """Register a new institution with pending approval status."""

    if not isinstance(institution_name, str) or not institution_name.strip():
        raise ValueError("Institution name is required.")

    if not isinstance(registration_number, str) or not registration_number.strip():
        raise ValueError("Registration number is required.")

    connection = get_connection()

    try:
        cursor = connection.execute(
            """
            INSERT INTO institutions
            (institution_name, registration_number, status)
            VALUES (?, ?, 'pending')
            """,
            (institution_name.strip(), registration_number.strip())
        )

        connection.commit()
        return cursor.lastrowid

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


def review_institution(institution_id, admin_id, new_status):
    """Allow an active administrator to approve or suspend an institution."""

    if new_status not in ("approved", "suspended"):
        raise ValueError("Invalid institution status.")

    connection = get_connection()

    try:
        admin = connection.execute(
            """
            SELECT role, is_active
            FROM users
            WHERE user_id = ?
            """,
            (admin_id,)
        ).fetchone()

        if not admin or admin["role"] != "admin" or not admin["is_active"]:
            raise PermissionError("Only an active administrator can review institutions.")

        institution = connection.execute(
            """
            SELECT status
            FROM institutions
            WHERE institution_id = ?
            """,
            (institution_id,)
        ).fetchone()

        if institution is None:
            raise ValueError("Institution not found.")

        if institution["status"] != "pending":
            raise ValueError("Only pending institutions can be reviewed.")

        connection.execute(
            """
            UPDATE institutions
            SET status = ?
            WHERE institution_id = ?
            """,
            (new_status, institution_id)
        )

        connection.execute(
            """
            INSERT INTO audit_logs (user_id, action, details)
            VALUES (?, ?, ?)
            """,
            (
                admin_id,
                "INSTITUTION_REVIEWED",
                f"Institution ID: {institution_id}; New status: {new_status}"
            )
        )

        connection.commit()
        return True

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


def get_institutions(status=None):
    """Retrieve registered institutions with an optional status filter."""

    connection = get_connection()

    try:
        if status is not None:
            if status not in ("pending", "approved", "suspended"):
                raise ValueError("Invalid institution status.")

            records = connection.execute(
                """
                SELECT institution_id, institution_name,
                       registration_number, status, created_at
                FROM institutions
                WHERE status = ?
                ORDER BY institution_id DESC
                """,
                (status,)
            ).fetchall()
        else:
            records = connection.execute(
                """
                SELECT institution_id, institution_name,
                       registration_number, status, created_at
                FROM institutions
                ORDER BY institution_id DESC
                """
            ).fetchall()

        return [dict(record) for record in records]

    finally:
        connection.close()


def create_institution_as_admin(admin_id, institution_name, registration_number):
    """Create an approved institution. Only active administrators may do this."""

    if not isinstance(institution_name, str) or not institution_name.strip():
        raise ValueError("Institution name is required.")

    if not isinstance(registration_number, str) or not registration_number.strip():
        raise ValueError("Registration number is required.")

    institution_name = institution_name.strip()
    registration_number = registration_number.strip()

    if len(institution_name) > 150 or len(registration_number) > 50:
        raise ValueError("Institution name or registration number is too long.")

    connection = get_connection()

    try:
        admin = connection.execute(
            """
            SELECT role, is_active
            FROM users
            WHERE user_id = ?
            """,
            (admin_id,)
        ).fetchone()

        if not admin or admin["role"] != "admin" or not admin["is_active"]:
            raise PermissionError("Only an active administrator can create institutions.")

        cursor = connection.execute(
            """
            INSERT INTO institutions
            (institution_name, registration_number, status)
            VALUES (?, ?, 'approved')
            """,
            (institution_name, registration_number)
        )
        institution_id = cursor.lastrowid

        connection.execute(
            """
            INSERT INTO audit_logs (user_id, action, details)
            VALUES (?, ?, ?)
            """,
            (
                admin_id,
                "INSTITUTION_CREATED",
                f"Institution ID: {institution_id}; Name: {institution_name}"
            )
        )

        connection.commit()
        return institution_id

    except PermissionError:
        connection.rollback()
        raise

    except Exception as error:
        connection.rollback()

        if "UNIQUE constraint failed" in str(error):
            raise ValueError(
                "An institution with this registration number already exists."
            ) from error

        raise

    finally:
        connection.close()
