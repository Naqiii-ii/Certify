"""Managing university-admin and student accounts.

Every function re-reads the actor from the database and enforces scope:
  * CEO: any university.
  * University admin: own university only; may manage OTHER admins of the
    same university only when the CEO granted `can_manage_admins`.
Nothing is ever hard-deleted: "remove" is a soft state that keeps history.
"""

import re

from werkzeug.security import generate_password_hash

from certify.database.connection import get_connection
from certify.services._authz import audit, begin, finish, load_actor

ACTIONS = ("deactivate", "reactivate", "remove")
MIN_PASSWORD_LENGTH = 10
_EMAIL = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_USERNAME = re.compile(r"^[A-Za-z0-9_.-]{3,40}$")

_STUDENT_STATE = {
    "deactivate": ("inactive", 0, False),
    "reactivate": ("active", 1, False),
    "remove": ("removed", 0, True),
}


class NotFound(LookupError):
    """Target missing OR outside the actor's scope (indistinguishable)."""


def _check_action(action):
    if action not in ACTIONS:
        raise ValueError("Unknown action.")


# ------------------------------------------------------------ admins

def create_university_admin(actor_id, institution_id, username, email,
                            full_name, password, can_manage_admins=False):
    """Create an additional admin for an approved university.

    The new account is active but its email is unverified: the person
    verifies it from the 'recover registration' page before first login.
    """

    username = (username or "").strip()
    email = (email or "").strip().lower()
    full_name = (full_name or "").strip()

    if not _USERNAME.match(username):
        raise ValueError(
            "Username must be 3-40 characters: letters, digits, . _ -")
    if not _EMAIL.match(email):
        raise ValueError("Enter a valid email address.")
    if not full_name or len(full_name) > 120:
        raise ValueError("Full name is required.")
    if len(password or "") < MIN_PASSWORD_LENGTH:
        raise ValueError(
            f"Password must contain at least {MIN_PASSWORD_LENGTH} characters.")

    connection = get_connection()
    ok = False

    try:
        begin(connection)
        actor = load_actor(connection, actor_id, "ceo", "university_admin")

        if actor["role"] == "university_admin":
            if not actor["can_manage_admins"] \
                    or actor["institution_id"] != institution_id:
                raise PermissionError("You cannot manage administrators.")
            can_manage_admins = False  # only the CEO grants this permission

        inst = connection.execute(
            "SELECT status FROM institutions WHERE institution_id = ?",
            (institution_id,)).fetchone()
        if inst is None or inst["status"] != "approved":
            raise ValueError("The university must be approved.")

        try:
            user_id = connection.execute(
                """
                INSERT INTO users (institution_id, username, password_hash,
                    role, email, email_verified, is_active, full_name,
                    can_manage_admins)
                VALUES (?, ?, ?, 'university_admin', ?, 0, 1, ?, ?)
                """,
                (institution_id, username, generate_password_hash(password),
                 email, full_name, 1 if can_manage_admins else 0),
            ).lastrowid
        except Exception as error:
            if "UNIQUE constraint failed" in str(error):
                raise ValueError(
                    "That username or email is already in use.") from error
            raise

        audit(connection, actor_id, "ADMIN_CREATED",
              f"Admin user {user_id} created for university "
              f"{institution_id}", institution_id)
        ok = True
        return user_id

    finally:
        finish(connection, ok)


def set_admin_status(actor_id, target_user_id, action):
    """Deactivate / reactivate / remove a university admin account."""

    _check_action(action)
    connection = get_connection()
    ok = False

    try:
        begin(connection)
        actor = load_actor(connection, actor_id, "ceo", "university_admin")

        target = connection.execute(
            "SELECT user_id, institution_id, role, is_active, removed_at "
            "FROM users WHERE user_id = ?", (target_user_id,)).fetchone()

        if target is None or target["role"] != "university_admin":
            raise NotFound("Administrator not found.")

        if actor["role"] == "university_admin":
            if (not actor["can_manage_admins"]
                    or target["institution_id"] != actor["institution_id"]):
                raise NotFound("Administrator not found.")
            if target["user_id"] == actor["user_id"]:
                raise PermissionError("You cannot change your own account.")

        if action == "reactivate" and target["removed_at"]:
            raise ValueError("A removed account cannot be reactivated.")
        if action == "remove" and target["removed_at"]:
            raise ValueError("This account is already removed.")

        if action == "reactivate":
            connection.execute(
                "UPDATE users SET is_active = 1 WHERE user_id = ?",
                (target_user_id,))
        elif action == "deactivate":
            connection.execute(
                "UPDATE users SET is_active = 0 WHERE user_id = ?",
                (target_user_id,))
        else:
            connection.execute(
                "UPDATE users SET is_active = 0, "
                "removed_at = CURRENT_TIMESTAMP WHERE user_id = ?",
                (target_user_id,))

        audit(connection, actor_id,
              {"deactivate": "ADMIN_DEACTIVATED",
               "reactivate": "ADMIN_REACTIVATED",
               "remove": "ADMIN_REMOVED"}[action],
              f"Admin user {target_user_id}", target["institution_id"])
        ok = True

    finally:
        finish(connection, ok)


def set_can_manage_admins(actor_id, target_user_id, allowed):
    """CEO grants or revokes permission to manage colleague admins."""

    connection = get_connection()
    ok = False

    try:
        begin(connection)
        load_actor(connection, actor_id, "ceo")

        target = connection.execute(
            "SELECT institution_id FROM users WHERE user_id = ? "
            "AND role = 'university_admin' AND removed_at IS NULL",
            (target_user_id,)).fetchone()
        if target is None:
            raise NotFound("Administrator not found.")

        connection.execute(
            "UPDATE users SET can_manage_admins = ? WHERE user_id = ?",
            (1 if allowed else 0, target_user_id))
        audit(connection, actor_id, "ADMIN_PERMISSION_CHANGED",
              f"Admin user {target_user_id}: can_manage_admins="
              f"{1 if allowed else 0}", target["institution_id"])
        ok = True

    finally:
        finish(connection, ok)


def list_admins(actor_id, institution_id=None):
    connection = get_connection()
    try:
        actor = load_actor(connection, actor_id, "ceo", "university_admin")
        if actor["role"] == "university_admin":
            institution_id = actor["institution_id"]

        sql = """
            SELECT u.user_id, u.username, u.full_name, u.email,
                   u.is_active, u.removed_at, u.can_manage_admins,
                   u.institution_id, i.institution_name
            FROM users u JOIN institutions i
              ON i.institution_id = u.institution_id
            WHERE u.role = 'university_admin'
        """
        params = []
        if institution_id is not None:
            sql += " AND u.institution_id = ?"
            params.append(institution_id)
        sql += " ORDER BY u.institution_id, u.user_id"
        return [dict(r) for r in connection.execute(sql, params).fetchall()]
    finally:
        connection.close()


# ---------------------------------------------------------- students

def set_student_status(actor_id, student_id, action):
    """Deactivate / reactivate / remove a student (roster row + account)."""

    _check_action(action)
    new_status, user_active, removing = _STUDENT_STATE[action]
    connection = get_connection()
    ok = False

    try:
        begin(connection)
        actor = load_actor(connection, actor_id, "ceo", "university_admin")

        student = connection.execute(
            "SELECT student_id, institution_id, status, user_id "
            "FROM students WHERE student_id = ?", (student_id,)).fetchone()

        if student is None or (
                actor["role"] == "university_admin"
                and student["institution_id"] != actor["institution_id"]):
            raise NotFound("Student not found.")

        if student["status"] == "removed":
            raise ValueError("A removed student cannot be changed.")

        connection.execute(
            "UPDATE students SET status = ?, removed_at = "
            "CASE WHEN ? THEN CURRENT_TIMESTAMP ELSE removed_at END "
            "WHERE student_id = ?", (new_status, removing, student_id))

        if student["user_id"]:
            connection.execute(
                "UPDATE users SET is_active = ?, removed_at = "
                "CASE WHEN ? THEN CURRENT_TIMESTAMP ELSE removed_at END "
                "WHERE user_id = ?",
                (user_active, removing, student["user_id"]))

        audit(connection, actor_id, f"STUDENT_{new_status.upper()}",
              f"Student {student_id}", student["institution_id"])
        ok = True

    finally:
        finish(connection, ok)


def list_students(actor_id, institution_id=None, registration_status=None):
    connection = get_connection()
    try:
        actor = load_actor(connection, actor_id, "ceo", "university_admin")
        if actor["role"] == "university_admin":
            institution_id = actor["institution_id"]

        sql = """
            SELECT s.student_id, s.student_number, s.full_name, s.email,
                   s.status, s.registration_status, s.user_id,
                   s.institution_id, i.institution_name
            FROM students s JOIN institutions i
              ON i.institution_id = s.institution_id
            WHERE 1 = 1
        """
        params = []
        if institution_id is not None:
            sql += " AND s.institution_id = ?"
            params.append(institution_id)
        if registration_status:
            sql += " AND s.registration_status = ?"
            params.append(registration_status)
        sql += " ORDER BY s.institution_id, s.student_number"
        return [dict(r) for r in connection.execute(sql, params).fetchall()]
    finally:
        connection.close()


# ------------------------------------------------- university profile

def get_university_profile(actor_id):
    connection = get_connection()
    try:
        actor = load_actor(connection, actor_id, "university_admin")
        row = connection.execute(
            "SELECT institution_id, institution_name, registration_number, "
            "official_email, contact_phone, address, website, description, "
            "status, accepts_registrations FROM institutions "
            "WHERE institution_id = ?", (actor["institution_id"],)).fetchone()
        return dict(row)
    finally:
        connection.close()


def update_university_profile(actor_id, contact_phone, address, website,
                              description):
    """Admins may edit contact details only - never name, registration
    number, official email or status (those need the CEO)."""

    values = [(v or "").strip() for v in
              (contact_phone, address, website, description)]
    limits = (40, 300, 200, 2000)
    if not values[0]:
        raise ValueError("Contact phone is required.")
    if any(len(v) > m for v, m in zip(values, limits)):
        raise ValueError("One of the fields is too long.")
    if values[2] and not re.match(r"^https?://", values[2], re.I):
        raise ValueError("Website must start with http:// or https://.")

    connection = get_connection()
    ok = False
    try:
        begin(connection)
        actor = load_actor(connection, actor_id, "university_admin")
        connection.execute(
            "UPDATE institutions SET contact_phone = ?, address = ?, "
            "website = ?, description = ? WHERE institution_id = ?",
            (values[0], values[1] or None, values[2] or None,
             values[3] or None, actor["institution_id"]))
        audit(connection, actor_id, "UNIVERSITY_PROFILE_UPDATED",
              "Contact details updated", actor["institution_id"])
        ok = True
    finally:
        finish(connection, ok)
