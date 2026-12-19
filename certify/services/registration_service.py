from werkzeug.security import generate_password_hash

from certify.database.connection import get_connection


def get_approved_institutions():
    """Return institutions available for public registration."""
    connection = get_connection()

    try:
        rows = connection.execute("""
            SELECT institution_id, institution_name, registration_number
            FROM institutions
            WHERE status = 'approved'
            ORDER BY institution_name COLLATE NOCASE
        """).fetchall()

        return [dict(row) for row in rows]

    finally:
        connection.close()


def register_user(
    username,
    email,
    password,
    institution_id=None,
    new_institution_name=None,
    new_registration_number=None
):
    """Register a verifier with an existing or newly submitted institution."""

    if not all(isinstance(value, str) for value in
               (username, email, password)):
        raise ValueError("Username, email and password are required.")

    username = username.strip()
    email = email.strip().lower()

    if not username or not email or not password:
        raise ValueError("All account fields are required.")

    if len(username) < 3:
        raise ValueError("Username must contain at least 3 characters.")

    if len(password) < 8:
        raise ValueError("Password must contain at least 8 characters.")

    if "@" not in email or "." not in email.split("@")[-1]:
        raise ValueError("Enter a valid email address.")

    use_new_institution = (
        bool(new_institution_name and new_institution_name.strip())
        or bool(new_registration_number and new_registration_number.strip())
    )

    if institution_id is not None and use_new_institution:
        raise ValueError("Select an existing institution OR submit a new one.")

    if institution_id is None and not use_new_institution:
        raise ValueError("An institution is required.")

    connection = get_connection()

    try:
        if institution_id is not None:
            institution = connection.execute("""
                SELECT institution_id
                FROM institutions
                WHERE institution_id = ? AND status = 'approved'
            """, (institution_id,)).fetchone()

            if institution is None:
                raise ValueError("Please select an approved institution.")

            selected_institution_id = institution["institution_id"]
            institution_status = "approved"

        else:
            if not isinstance(new_institution_name, str) or not new_institution_name.strip():
                raise ValueError("New institution name is required.")

            if not isinstance(new_registration_number, str) or not new_registration_number.strip():
                raise ValueError("Institution registration number is required.")

            cursor = connection.execute("""
                INSERT INTO institutions (
                    institution_name,
                    registration_number,
                    status
                )
                VALUES (?, ?, 'pending')
            """, (
                new_institution_name.strip(),
                new_registration_number.strip()
            ))

            selected_institution_id = cursor.lastrowid
            institution_status = "pending"

        cursor = connection.execute("""
            INSERT INTO users (
                institution_id,
                username,
                password_hash,
                role,
                email,
                email_verified,
                is_active
            )
            VALUES (?, ?, ?, 'verifier', ?, 0, 1)
        """, (
            selected_institution_id,
            username,
            generate_password_hash(password),
            email
        ))

        user_id = cursor.lastrowid
        connection.commit()

        return {
            "user_id": user_id,
            "institution_id": selected_institution_id,
            "institution_status": institution_status,
            "email": email,
            "role": "verifier"
        }

    except ValueError:
        connection.rollback()
        raise

    except Exception as error:
        connection.rollback()

        if "UNIQUE constraint failed" in str(error):
            raise ValueError(
                "Username, email or institution registration number already exists."
            ) from error

        raise

    finally:
        connection.close()
