"""University applications: submit -> email OTP -> pending -> CEO decision.

Submission creates, in ONE transaction:
  * an institution with status 'pending' (cannot register students or issue),
  * an INACTIVE university_admin user for the representative,
  * a university_applications row in 'awaiting_verification'.
The representative's login email is the university's official email, so the
OTP proves control of it. Nothing becomes active until the CEO approves.
"""

import logging
import re

from werkzeug.security import generate_password_hash

from certify.database.connection import get_connection
from certify.services.email_auth_service import send_user_otp
from certify.services.settings_service import get_setting

logger = logging.getLogger(__name__)

MIN_PASSWORD_LENGTH = 10
_EMAIL = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_USERNAME = re.compile(r"^[A-Za-z0-9_.-]{3,40}$")

_LIMITS = {
    "university_name": 200, "registration_number": 80, "official_email": 200,
    "representative_name": 120, "contact_phone": 40, "address": 300,
    "website": 200, "description": 2000,
}


class ApplicationError(ValueError):
    """User-correctable problem with an application."""


def _clean(form, key, required=True):
    value = form.get(key, "")
    value = value.strip() if isinstance(value, str) else ""
    if required and not value:
        raise ApplicationError("Please fill in all required fields.")
    if len(value) > _LIMITS.get(key, 200):
        raise ApplicationError("One of the fields is too long.")
    if "\x00" in value:
        raise ApplicationError("Invalid characters in the application.")
    return value


def submit_university_application(form):
    """Validate and store an application, then send the email OTP."""

    if not get_setting("university_registration_open"):
        raise ApplicationError(
            "University registration is currently closed."
        )

    data = {k: _clean(form, k, required=k in (
        "university_name", "registration_number", "official_email",
        "representative_name", "contact_phone")) for k in _LIMITS}
    username = (form.get("username") or "").strip()
    password = form.get("password") or ""

    data["official_email"] = data["official_email"].lower()
    if not _EMAIL.match(data["official_email"]):
        raise ApplicationError("Enter a valid official email address.")
    if data["website"] and not re.match(r"^https?://", data["website"], re.I):
        raise ApplicationError("Website must start with http:// or https://.")
    if not _USERNAME.match(username):
        raise ApplicationError(
            "Username must be 3-40 characters: letters, digits, . _ -"
        )
    if len(password) < MIN_PASSWORD_LENGTH:
        raise ApplicationError(
            f"Password must contain at least {MIN_PASSWORD_LENGTH} characters."
        )

    connection = get_connection()

    try:
        connection.execute("BEGIN IMMEDIATE")

        institution_id = connection.execute(
            """
            INSERT INTO institutions (
                institution_name, registration_number, status,
                official_email, contact_phone, address, website, description
            )
            VALUES (?, ?, 'pending', ?, ?, ?, ?, ?)
            """,
            (data["university_name"], data["registration_number"],
             data["official_email"], data["contact_phone"],
             data["address"] or None, data["website"] or None,
             data["description"] or None),
        ).lastrowid

        user_id = connection.execute(
            """
            INSERT INTO users (
                institution_id, username, password_hash, role, email,
                email_verified, is_active, full_name, contact_phone
            )
            VALUES (?, ?, ?, 'university_admin', ?, 0, 0, ?, ?)
            """,
            (institution_id, username, generate_password_hash(password),
             data["official_email"], data["representative_name"],
             data["contact_phone"]),
        ).lastrowid

        connection.execute(
            """
            INSERT INTO university_applications (
                institution_id, user_id, representative_name
            )
            VALUES (?, ?, ?)
            """,
            (institution_id, user_id, data["representative_name"]),
        )
        connection.commit()

    except ApplicationError:
        connection.rollback()
        raise
    except Exception as error:
        if connection.in_transaction:
            connection.rollback()
        if "UNIQUE constraint failed" in str(error):
            raise ApplicationError(
                "That username, email or registration number is "
                "already registered."
            ) from error
        raise
    finally:
        connection.close()

    result = {
        "user_id": user_id,
        "institution_id": institution_id,
        "challenge_id": None,
        "email_sent": False,
    }

    try:
        challenge = send_user_otp(user_id, purpose="registration")
        result["challenge_id"] = challenge["challenge_id"]
        result["email_sent"] = True
    except Exception:  # applicant can request another code from the next page
        logger.exception("University application OTP delivery failed.")

    return result
