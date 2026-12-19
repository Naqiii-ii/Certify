"""Secure CEO setup (the ONLY way a CEO account is created).

    python -m certify.scripts.create_ceo
        Create the first CEO. Prompts for the password (hidden input).

    python -m certify.scripts.create_ceo --promote USERNAME
        Activate a legacy admin account that the migration turned into an
        inactive CEO record (listed by `python -m certify.scripts.migrate`).

Refuses to run if an active CEO already exists. The password is never
printed, logged or passed on the command line.
"""

import argparse
import getpass
import re
import sys

from werkzeug.security import generate_password_hash

from certify.database.connection import get_connection
from certify.services.audit_service import record_audit_event

MIN_PASSWORD_LENGTH = 12
_EMAIL = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


class CeoSetupError(Exception):
    """Raised for any reason the CEO account cannot be set up."""


def _check_password(password):
    if len(password) < MIN_PASSWORD_LENGTH:
        raise CeoSetupError(
            f"Password must contain at least {MIN_PASSWORD_LENGTH} characters."
        )
    if password.lower() == password or password.upper() == password \
            or not any(c.isdigit() for c in password):
        raise CeoSetupError(
            "Password must mix upper and lower case letters and digits."
        )


def _active_ceo_exists(connection):
    return connection.execute(
        "SELECT 1 FROM users WHERE role = 'ceo' AND is_active = 1 "
        "AND removed_at IS NULL"
    ).fetchone() is not None


def create_ceo(username, email, password, full_name):
    """Create the first CEO. Returns the new user id."""

    username = (username or "").strip()
    email = (email or "").strip().lower()
    full_name = (full_name or "").strip()

    if len(username) < 3:
        raise CeoSetupError("Username must contain at least 3 characters.")
    if not _EMAIL.match(email):
        raise CeoSetupError("Enter a valid email address.")
    if not full_name:
        raise CeoSetupError("Full name is required.")
    _check_password(password or "")

    connection = get_connection()

    try:
        connection.execute("BEGIN IMMEDIATE")

        if _active_ceo_exists(connection):
            raise CeoSetupError(
                "An active CEO account already exists. "
                "Setup refused; manage it from the CEO dashboard."
            )

        try:
            cursor = connection.execute(
                """
                INSERT INTO users (
                    institution_id, username, password_hash, role, email,
                    email_verified, is_active, full_name
                )
                VALUES (NULL, ?, ?, 'ceo', ?, 1, 1, ?)
                """,
                (username, generate_password_hash(password), email, full_name),
            )
        except Exception as error:
            if "UNIQUE constraint failed" in str(error):
                raise CeoSetupError(
                    "That username or email is already in use."
                ) from error
            raise

        user_id = cursor.lastrowid
        connection.commit()
    except BaseException:
        if connection.in_transaction:
            connection.rollback()
        raise
    finally:
        connection.close()

    record_audit_event(user_id, "CEO_CREATED",
                       "CEO account created through the setup script.")
    return user_id


def promote_ceo(username):
    """Activate a migrated legacy-admin CEO record. Returns the user id."""

    username = (username or "").strip()
    connection = get_connection()

    try:
        connection.execute("BEGIN IMMEDIATE")

        if _active_ceo_exists(connection):
            raise CeoSetupError(
                "An active CEO account already exists. Promotion refused."
            )

        row = connection.execute(
            """
            SELECT u.user_id, u.email
            FROM users u
            JOIN migration_review r ON r.user_id = u.user_id
            WHERE u.username = ? AND u.role = 'ceo'
              AND r.legacy_role = 'admin' AND u.removed_at IS NULL
            """,
            (username,),
        ).fetchone()

        if row is None:
            raise CeoSetupError(
                "No migrated legacy admin account with that username."
            )
        if not row["email"] or not _EMAIL.match(row["email"]):
            raise CeoSetupError(
                "That account has no valid email address, which login "
                "verification needs. Create a new CEO instead."
            )

        connection.execute(
            "UPDATE users SET is_active = 1, email_verified = 1 "
            "WHERE user_id = ?",
            (row["user_id"],),
        )
        connection.commit()
        user_id = row["user_id"]
    except BaseException:
        if connection.in_transaction:
            connection.rollback()
        raise
    finally:
        connection.close()

    record_audit_event(user_id, "CEO_PROMOTED",
                       "Legacy admin account activated as CEO via script.")
    return user_id


def _prompt_new_ceo():
    username = input("CEO username: ")
    full_name = input("Full name: ")
    email = input("Email (receives login codes): ")
    password = getpass.getpass("Password: ")
    if getpass.getpass("Repeat password: ") != password:
        raise CeoSetupError("Passwords do not match.")
    return username, email, password, full_name


def main(argv=None):
    parser = argparse.ArgumentParser(description="Create or activate the CEO.")
    parser.add_argument("--promote", metavar="USERNAME",
                        help="activate a migrated legacy admin as CEO")
    args = parser.parse_args(argv)

    from certify.database.migrations import ensure_schema_current
    try:
        ensure_schema_current()
        if args.promote:
            promote_ceo(args.promote)
            print(f"Account '{args.promote}' is now the active CEO.")
        else:
            create_ceo(*_prompt_new_ceo())
            print("CEO account created. You can now sign in.")
    except CeoSetupError as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1
    except Exception:  # noqa: BLE001 - never echo internals/secrets
        print("Error: setup failed unexpectedly. Nothing was changed.",
              file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
