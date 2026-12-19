import csv
import io
import re

from certify.database.connection import get_connection


UNIVERSITY_NOT_FOUND_MESSAGE = (
    "University Not Found. Please select a valid approved institution."
)

AFFILIATION_NOT_VERIFIED_MESSAGE = (
    "University Affiliation Not Verified. We couldn't find your student "
    "record at the selected institution. Please check your username and "
    "university name and try again."
)

TOO_MANY_ATTEMPTS_MESSAGE = (
    "Too many unsuccessful attempts. Please wait a few minutes and try again."
)

MAX_FAILED_ATTEMPTS = 10
ATTEMPT_WINDOW_MINUTES = 15

MAX_IMPORT_ROWS = 5000
EMAIL_PATTERN = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


class UniversityNotFoundError(ValueError):
    """The named university is unknown or not approved."""


class AffiliationNotVerifiedError(ValueError):
    """No matching student record exists for this user."""


class TooManyAttemptsError(ValueError):
    """Too many failed verification attempts."""


def _audit(connection, user_id, action, details):
    connection.execute(
        """
        INSERT INTO audit_logs (user_id, action, details)
        VALUES (?, ?, ?)
        """,
        (user_id, action, details)
    )


def get_affiliation(user_id):
    """Return the user's currently valid university affiliation, or None.

    Everything is re-checked on every call, so deactivating a student,
    suspending a university or changing an account email immediately
    removes access.
    """

    connection = get_connection()

    try:
        row = connection.execute(
            """
            SELECT a.institution_id, i.institution_name,
                   s.student_id, s.student_number
            FROM user_affiliations a
            JOIN users u ON u.user_id = a.user_id
            JOIN institutions i ON i.institution_id = a.institution_id
            JOIN students s ON s.student_id = a.student_id
                           AND s.institution_id = a.institution_id
            WHERE a.user_id = ?
              AND u.is_active = 1
              AND u.email_verified = 1
              AND i.status = 'approved'
              AND s.status = 'active'
              AND lower(s.email) = lower(u.email)
            """,
            (user_id,)
        ).fetchone()

        return dict(row) if row else None

    finally:
        connection.close()


def has_verification_access(user_id):
    """Administrators, or users with a currently valid affiliation."""

    connection = get_connection()

    try:
        user = connection.execute(
            "SELECT role, is_active FROM users WHERE user_id = ?",
            (user_id,)
        ).fetchone()
    finally:
        connection.close()

    if user is None or not user["is_active"]:
        return False

    if user["role"] == "admin":
        return True

    return get_affiliation(user_id) is not None


def get_verification_scope(user_id):
    """Return the institution_id a user may access, or None for admins."""

    connection = get_connection()

    try:
        user = connection.execute(
            "SELECT role FROM users WHERE user_id = ?", (user_id,)
        ).fetchone()
    finally:
        connection.close()

    if user is not None and user["role"] == "admin":
        return None

    affiliation = get_affiliation(user_id)
    return affiliation["institution_id"] if affiliation else -1


def certificate_institution_id(certificate_id):
    """Return the institution that owns a certificate, or None."""

    if not isinstance(certificate_id, str):
        return None

    connection = get_connection()

    try:
        row = connection.execute(
            "SELECT institution_id FROM certificates WHERE certificate_id = ?",
            (certificate_id,)
        ).fetchone()

        return row["institution_id"] if row else None

    finally:
        connection.close()


def verify_university_affiliation(user_id, university_name):
    """Verify, on the server, that the user is a student of the university.

    The university is found by name among approved institutions only. The
    student record is matched using the email address that the user has
    already verified by OTP. Nothing supplied by the browser other than the
    university name is used.
    """

    connection = get_connection()

    try:
        user = connection.execute(
            """
            SELECT user_id, username, role, email, email_verified, is_active
            FROM users
            WHERE user_id = ?
            """,
            (user_id,)
        ).fetchone()

        if user is None or not user["is_active"]:
            raise PermissionError("Active user account required.")

        if user["role"] == "admin":
            raise PermissionError(
                "Administrators do not require university verification."
            )

        failures = connection.execute(
            """
            SELECT COUNT(*) AS total
            FROM audit_logs
            WHERE user_id = ?
              AND action = 'AFFILIATION_VERIFICATION_FAILED'
              AND timestamp > datetime('now', ?)
            """,
            (user_id, f"-{ATTEMPT_WINDOW_MINUTES} minutes")
        ).fetchone()["total"]

        if failures >= MAX_FAILED_ATTEMPTS:
            raise TooManyAttemptsError(TOO_MANY_ATTEMPTS_MESSAGE)

        name = university_name.strip() if isinstance(university_name, str) else ""
        logged_name = name[:80]

        institutions = []
        if name:
            institutions = connection.execute(
                """
                SELECT institution_id, institution_name
                FROM institutions
                WHERE institution_name = ? COLLATE NOCASE
                  AND status = 'approved'
                """,
                (name,)
            ).fetchall()

        if not institutions:
            _audit(
                connection, user_id, "AFFILIATION_VERIFICATION_FAILED",
                f"University not recognised: {logged_name}"
            )
            connection.commit()
            raise UniversityNotFoundError(UNIVERSITY_NOT_FOUND_MESSAGE)

        student = None
        institution = None

        if user["email"] and user["email_verified"]:
            for candidate in institutions:
                record = connection.execute(
                    """
                    SELECT s.student_id
                    FROM students s
                    WHERE s.institution_id = ?
                      AND lower(s.email) = lower(?)
                      AND s.status = 'active'
                      AND NOT EXISTS (
                          SELECT 1 FROM user_affiliations a
                          WHERE a.student_id = s.student_id
                            AND a.user_id != ?
                      )
                    """,
                    (candidate["institution_id"], user["email"], user_id)
                ).fetchone()

                if record:
                    student = record
                    institution = candidate
                    break

        if student is None:
            _audit(
                connection, user_id, "AFFILIATION_VERIFICATION_FAILED",
                f"Student record not matched for: {logged_name}"
            )
            connection.commit()
            raise AffiliationNotVerifiedError(AFFILIATION_NOT_VERIFIED_MESSAGE)

        connection.execute(
            "DELETE FROM user_affiliations WHERE user_id = ?", (user_id,)
        )
        connection.execute(
            """
            INSERT INTO user_affiliations (user_id, institution_id, student_id)
            VALUES (?, ?, ?)
            """,
            (user_id, institution["institution_id"], student["student_id"])
        )
        _audit(
            connection, user_id, "AFFILIATION_VERIFIED",
            f"Institution ID: {institution['institution_id']}"
        )
        connection.commit()

        return {
            "institution_id": institution["institution_id"],
            "institution_name": institution["institution_name"],
        }

    except (UniversityNotFoundError, AffiliationNotVerifiedError,
            TooManyAttemptsError, PermissionError):
        raise

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


def import_students_csv(admin_id, institution_id, csv_text):
    """Import student records for one approved institution (admin only).

    Required CSV columns: student_number, full_name, email.
    Duplicates and invalid rows are skipped and reported.
    """

    if not isinstance(csv_text, str) or not csv_text.strip():
        raise ValueError("The CSV file is empty.")

    reader = csv.DictReader(io.StringIO(csv_text))

    if reader.fieldnames is None:
        raise ValueError("The CSV file is empty.")

    fields = {
        (name or "").strip().lower(): name for name in reader.fieldnames
    }
    required = ("student_number", "full_name", "email")

    if not all(column in fields for column in required):
        raise ValueError(
            "The CSV must contain the columns: student_number, full_name, email."
        )

    connection = get_connection()

    try:
        admin = connection.execute(
            "SELECT role, is_active FROM users WHERE user_id = ?",
            (admin_id,)
        ).fetchone()

        if not admin or admin["role"] != "admin" or not admin["is_active"]:
            raise PermissionError("Only an active administrator can import students.")

        institution = connection.execute(
            "SELECT institution_id, status FROM institutions"
            " WHERE institution_id = ?",
            (institution_id,)
        ).fetchone()

        if institution is None or institution["status"] != "approved":
            raise ValueError("Please select a valid approved institution.")

        imported = 0
        skipped = []

        for line_number, row in enumerate(reader, start=2):
            if line_number - 1 > MAX_IMPORT_ROWS:
                raise ValueError(
                    f"The CSV may contain at most {MAX_IMPORT_ROWS} rows."
                )

            number = (row.get(fields["student_number"]) or "").strip()
            name = (row.get(fields["full_name"]) or "").strip()
            email = (row.get(fields["email"]) or "").strip().lower()

            if not number or not name or not email:
                skipped.append((line_number, "Missing required value."))
                continue

            if not EMAIL_PATTERN.match(email) or len(email) > 254:
                skipped.append((line_number, "Invalid email address."))
                continue

            if len(number) > 50 or len(name) > 150:
                skipped.append((line_number, "Value too long."))
                continue

            try:
                connection.execute(
                    """
                    INSERT INTO students
                    (institution_id, student_number, full_name, email)
                    VALUES (?, ?, ?, ?)
                    """,
                    (institution_id, number, name, email)
                )
                imported += 1
            except Exception as error:
                if "UNIQUE constraint failed" in str(error):
                    skipped.append(
                        (line_number, "Duplicate student number or email.")
                    )
                else:
                    raise

        _audit(
            connection, admin_id, "STUDENTS_IMPORTED",
            f"Institution ID: {institution_id}; Imported: {imported}; "
            f"Skipped: {len(skipped)}"
        )
        connection.commit()

        return {"imported": imported, "skipped": skipped}

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()
