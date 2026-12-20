"""Student registration, roster management and approval.

A student can only register against an existing roster row that a
university admin created: roll number, full name and email must all match.
The new account is bound to that row, so nobody can claim another student's
record or switch university afterwards.
"""

import csv
import io
import re

from werkzeug.security import generate_password_hash

from certify.database.connection import get_connection
from certify.services import notification_service
from certify.services._authz import audit, begin, finish, load_actor
from certify.services.account_service import NotFound
from certify.services.email_auth_service import send_user_otp

MIN_PASSWORD_LENGTH = 10
MAX_CSV_ROWS = 5000
MAX_CSV_BYTES = 1_000_000
_EMAIL = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_USERNAME = re.compile(r"^[A-Za-z0-9_.-]{3,40}$")

NO_MATCH = ("We could not match these details with the university's "
            "student records. Check them or contact your university.")


class RegistrationError(ValueError):
    """User-correctable registration problem."""


def _norm(text):
    return " ".join((text or "").split()).casefold()


def get_open_universities():
    connection = get_connection()
    try:
        return [dict(r) for r in connection.execute(
            "SELECT institution_id, institution_name FROM institutions "
            "WHERE status = 'approved' AND accepts_registrations = 1 "
            "ORDER BY institution_name COLLATE NOCASE")]
    finally:
        connection.close()


def register_student(form):
    """Create the student account, bind it to its roster row, send the OTP."""

    try:
        institution_id = int(form.get("institution_id", ""))
    except (TypeError, ValueError):
        raise RegistrationError("Please select your university.") from None

    full_name = (form.get("full_name") or "").strip()
    number = (form.get("student_number") or "").strip()
    email = (form.get("email") or "").strip().lower()
    username = (form.get("username") or "").strip()
    password = form.get("password") or ""

    if not full_name or not number or not email:
        raise RegistrationError("Please fill in all required fields.")
    if max(len(full_name), len(number), len(email)) > 200:
        raise RegistrationError("One of the fields is too long.")
    if not _EMAIL.match(email):
        raise RegistrationError("Enter a valid email address.")
    if not _USERNAME.match(username):
        raise RegistrationError(
            "Username must be 3-40 characters: letters, digits, . _ -")
    if len(password) < MIN_PASSWORD_LENGTH:
        raise RegistrationError(
            f"Password must contain at least {MIN_PASSWORD_LENGTH} characters.")

    connection = get_connection()
    ok = False

    try:
        begin(connection)

        uni = connection.execute(
            "SELECT status, accepts_registrations FROM institutions "
            "WHERE institution_id = ?", (institution_id,)).fetchone()
        if uni is None or uni["status"] != "approved":
            raise RegistrationError("Please select an approved university.")
        if not uni["accepts_registrations"]:
            raise RegistrationError(
                "This university is not accepting registrations right now.")

        row = connection.execute(
            "SELECT student_id, full_name, email, status, user_id, "
            "registration_status FROM students "
            "WHERE institution_id = ? AND student_number = ?",
            (institution_id, number)).fetchone()

        if (row is None or row["status"] != "active"
                or row["user_id"] is not None
                or row["registration_status"] != "unclaimed"
                or _norm(row["full_name"]) != _norm(full_name)
                or row["email"].lower() != email):
            raise RegistrationError(NO_MATCH)

        try:
            user_id = connection.execute(
                """
                INSERT INTO users (institution_id, username, password_hash,
                    role, email, email_verified, is_active, full_name)
                VALUES (?, ?, ?, 'student', ?, 0, 1, ?)
                """,
                (institution_id, username, generate_password_hash(password),
                 email, row["full_name"])).lastrowid
        except Exception as error:
            if "UNIQUE constraint failed" in str(error):
                raise RegistrationError(
                    "That username or email is already registered.") from error
            raise

        connection.execute(
            "UPDATE students SET user_id = ?, registration_status = 'pending' "
            "WHERE student_id = ?", (user_id, row["student_id"]))
        audit(connection, user_id, "STUDENT_REGISTERED",
              f"Student {row['student_id']} requested approval",
              institution_id)
        ok = True
    finally:
        finish(connection, ok)

    result = {"user_id": user_id, "challenge_id": None, "email_sent": False}
    try:
        challenge = send_user_otp(user_id, purpose="registration")
        result["challenge_id"] = challenge["challenge_id"]
        result["email_sent"] = True
    except Exception:
        import logging
        logging.getLogger(__name__).exception("Student OTP delivery failed.")
    return result


# ------------------------------------------------------------ roster

def add_student(actor_id, student_number, full_name, email):
    """Register a student on the admin's own university roster."""

    number = (student_number or "").strip()
    name = (full_name or "").strip()
    email = (email or "").strip().lower()

    if not number or not name or max(len(number), len(name)) > 200:
        raise ValueError("Roll number and full name are required.")
    if not _EMAIL.match(email):
        raise ValueError("Enter a valid student email address.")

    connection = get_connection()
    ok = False
    try:
        begin(connection)
        actor = load_actor(connection, actor_id, "university_admin")
        try:
            sid = connection.execute(
                "INSERT INTO students (institution_id, student_number, "
                "full_name, email) VALUES (?, ?, ?, ?)",
                (actor["institution_id"], number, name, email)).lastrowid
        except Exception as error:
            if "UNIQUE constraint failed" in str(error):
                raise ValueError(
                    "That roll number already exists at your university."
                ) from error
            raise
        audit(connection, actor_id, "STUDENT_ADDED",
              f"Student {sid} added to roster", actor["institution_id"])
        ok = True
        return sid
    finally:
        finish(connection, ok)


def import_students_csv(actor_id, content):
    """Bulk roster import (columns: student_number, full_name, email).

    Returns {"added": n, "skipped": [(line, reason), ...]}. Rows are always
    added to the ACTOR's university; a university column is never read.
    """

    if isinstance(content, bytes):
        if len(content) > MAX_CSV_BYTES:
            raise ValueError("The CSV file is too large.")
        try:
            content = content.decode("utf-8-sig")
        except UnicodeDecodeError:
            raise ValueError("The CSV file must be UTF-8 text.") from None
    elif len(content) > MAX_CSV_BYTES:
        raise ValueError("The CSV file is too large.")

    reader = csv.DictReader(io.StringIO(content))
    needed = {"student_number", "full_name", "email"}
    if not reader.fieldnames or not needed <= {
            (f or "").strip().lower() for f in reader.fieldnames}:
        raise ValueError(
            "The CSV needs the columns: student_number, full_name, email.")

    rows = []
    for index, raw in enumerate(reader, start=2):
        if index - 1 > MAX_CSV_ROWS:
            raise ValueError(f"At most {MAX_CSV_ROWS} rows can be imported.")
        rows.append((index, {(k or "").strip().lower(): (v or "").strip()
                             for k, v in raw.items()}))

    connection = get_connection()
    ok = False
    added, skipped = 0, []
    try:
        begin(connection)
        actor = load_actor(connection, actor_id, "university_admin")

        for line, r in rows:
            number, name = r.get("student_number", ""), r.get("full_name", "")
            email = r.get("email", "").lower()
            if not number or not name or not _EMAIL.match(email) \
                    or max(len(number), len(name), len(email)) > 200:
                skipped.append((line, "invalid row"))
                continue
            cursor = connection.execute(
                "INSERT OR IGNORE INTO students (institution_id, "
                "student_number, full_name, email) VALUES (?, ?, ?, ?)",
                (actor["institution_id"], number, name, email))
            if cursor.rowcount:
                added += 1
            else:
                skipped.append((line, "duplicate roll number"))

        audit(connection, actor_id, "STUDENTS_IMPORTED",
              f"{added} added, {len(skipped)} skipped",
              actor["institution_id"])
        ok = True
    finally:
        finish(connection, ok)
    return {"added": added, "skipped": skipped}


# ---------------------------------------------------------- approval

def review_student(actor_id, student_id, approve, note=""):
    """Approve or reject a pending registration (own university only)."""

    note = (note or "").strip()
    if len(note) > 500:
        raise ValueError("The note is too long.")

    connection = get_connection()
    ok = False
    try:
        begin(connection)
        actor = load_actor(connection, actor_id, "university_admin")

        row = connection.execute(
            "SELECT s.student_id, s.institution_id, s.registration_status, "
            "s.status, s.full_name, u.email, u.email_verified "
            "FROM students s LEFT JOIN users u ON u.user_id = s.user_id "
            "WHERE s.student_id = ?", (student_id,)).fetchone()

        if row is None or row["institution_id"] != actor["institution_id"]:
            raise NotFound("Student not found.")
        if row["registration_status"] != "pending":
            raise ValueError("Only pending registrations can be reviewed.")
        if approve and not row["email_verified"]:
            raise ValueError(
                "The student has not verified their email address yet.")

        new = "approved" if approve else "rejected"
        connection.execute(
            "UPDATE students SET registration_status = ?, reviewed_by = ?, "
            "reviewed_at = CURRENT_TIMESTAMP, review_note = ? "
            "WHERE student_id = ?", (new, actor_id, note or None, student_id))
        audit(connection, actor_id,
              "STUDENT_APPROVED" if approve else "STUDENT_REJECTED",
              f"Student {student_id}", actor["institution_id"])
        ok = True
    finally:
        finish(connection, ok)

    if row["email"]:
        if approve:
            notification_service.notify(
                row["email"], "Your CERTIFY registration was approved",
                "Your university approved your registration. You can now "
                "see your certificates once they are issued.")
        else:
            notification_service.notify(
                row["email"], "Your CERTIFY registration was not approved",
                "Your university did not approve your registration."
                + (f"\nReason: {note}" if note else ""))
    return True


def get_student_profile(user_id):
    """The signed-in student's own record (read by user id from the session)."""
    connection = get_connection()
    try:
        row = connection.execute(
            "SELECT s.student_id, s.student_number, s.full_name, s.status, "
            "s.registration_status, s.review_note, i.institution_name, "
            "i.status AS institution_status "
            "FROM students s JOIN institutions i "
            "ON i.institution_id = s.institution_id WHERE s.user_id = ?",
            (user_id,)).fetchone()
        return dict(row) if row else None
    finally:
        connection.close()
