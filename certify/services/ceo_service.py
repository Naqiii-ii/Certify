"""CEO-only workflows: university applications and university status."""

import logging

from certify.database.connection import get_connection
from certify.services import notification_service
from certify.services._authz import audit, begin, finish, load_actor

logger = logging.getLogger(__name__)

NOTE_MAX = 500

_STATUS_ACTIONS = {
    # action: (allowed current statuses, new status, audit action)
    "suspend": (("approved",), "suspended", "UNIVERSITY_SUSPENDED"),
    "reactivate": (("suspended",), "approved", "UNIVERSITY_REACTIVATED"),
    "remove": (("approved", "suspended", "rejected"), "removed",
               "UNIVERSITY_REMOVED"),
}


def _note(note):
    note = (note or "").strip()
    if len(note) > NOTE_MAX:
        raise ValueError("The note is too long.")
    return note


def list_applications(status=None):
    connection = get_connection()
    try:
        sql = """
            SELECT a.application_id, a.status, a.submitted_at, a.reviewed_at,
                   a.review_note, a.representative_name,
                   i.institution_id, i.institution_name,
                   i.registration_number, i.official_email, i.contact_phone,
                   i.address, i.website, i.description,
                   u.username AS applicant_username
            FROM university_applications a
            JOIN institutions i ON i.institution_id = a.institution_id
            JOIN users u ON u.user_id = a.user_id
        """
        params = ()
        if status:
            sql += " WHERE a.status = ?"
            params = (status,)
        sql += " ORDER BY a.application_id DESC"
        return [dict(r) for r in connection.execute(sql, params).fetchall()]
    finally:
        connection.close()


def _review(actor_id, application_id, approve, note):
    note = _note(note)
    connection = get_connection()
    ok = False

    try:
        begin(connection)
        load_actor(connection, actor_id, "ceo")

        app_row = connection.execute(
            """
            SELECT a.application_id, a.status, a.institution_id, a.user_id,
                   i.institution_name, i.official_email, u.email
            FROM university_applications a
            JOIN institutions i ON i.institution_id = a.institution_id
            JOIN users u ON u.user_id = a.user_id
            WHERE a.application_id = ?
            """,
            (application_id,),
        ).fetchone()

        if app_row is None:
            raise ValueError("Application not found.")
        if app_row["status"] != "pending":
            raise ValueError(
                "Only applications with a verified email that are still "
                "pending can be reviewed."
            )

        new_app = "approved" if approve else "rejected"
        new_inst = "approved" if approve else "rejected"

        connection.execute(
            """
            UPDATE university_applications
            SET status = ?, reviewed_by = ?, reviewed_at = CURRENT_TIMESTAMP,
                review_note = ?
            WHERE application_id = ?
            """,
            (new_app, actor_id, note or None, application_id),
        )
        connection.execute(
            """
            UPDATE institutions
            SET status = ?, reviewed_by = ?, reviewed_at = CURRENT_TIMESTAMP,
                review_note = ?
            WHERE institution_id = ?
            """,
            (new_inst, actor_id, note or None, app_row["institution_id"]),
        )

        if approve:
            # Role assignment and approval happen in the same transaction.
            connection.execute(
                "UPDATE users SET is_active = 1, role = 'university_admin' "
                "WHERE user_id = ?",
                (app_row["user_id"],),
            )

        audit(connection, actor_id,
              "UNIVERSITY_APPROVED" if approve else "UNIVERSITY_REJECTED",
              f"Application {application_id}; University ID "
              f"{app_row['institution_id']}",
              app_row["institution_id"])
        ok = True

    finally:
        finish(connection, ok)

    _notify_applicant(app_row, approve, note)
    return True


def _notify_applicant(app_row, approve, note):
    name = app_row["institution_name"]
    if approve:
        subject = "Your CERTIFY university application was approved"
        body = (f"Good news: the application for {name} has been approved.\n"
                "You can now sign in with the username and password you "
                "chose during registration.")
    else:
        subject = "Your CERTIFY university application was not approved"
        body = (f"The application for {name} was not approved.\n"
                + (f"Reason given: {note}\n" if note else ""))

    notification_service.notify(app_row["email"], subject, body)


def approve_application(actor_id, application_id, note=""):
    return _review(actor_id, application_id, True, note)


def reject_application(actor_id, application_id, note=""):
    return _review(actor_id, application_id, False, note)


def set_university_status(actor_id, institution_id, action):
    """Suspend, reactivate or (softly) remove a university. CEO only."""

    if action not in _STATUS_ACTIONS:
        raise ValueError("Unknown action.")

    allowed, new_status, audit_action = _STATUS_ACTIONS[action]
    connection = get_connection()
    ok = False

    try:
        begin(connection)
        load_actor(connection, actor_id, "ceo")

        row = connection.execute(
            "SELECT status FROM institutions WHERE institution_id = ?",
            (institution_id,),
        ).fetchone()

        if row is None:
            raise ValueError("University not found.")
        if row["status"] not in allowed:
            raise ValueError(
                f"A {row['status']} university cannot be {action}d."
            )

        connection.execute(
            """
            UPDATE institutions
            SET status = ?,
                removed_at = CASE WHEN ? = 'removed'
                                  THEN CURRENT_TIMESTAMP ELSE removed_at END
            WHERE institution_id = ?
            """,
            (new_status, new_status, institution_id),
        )
        audit(connection, actor_id, audit_action,
              f"University ID {institution_id}: {row['status']} -> "
              f"{new_status}", institution_id)
        ok = True

    finally:
        finish(connection, ok)

    return new_status


def set_accepts_registrations(actor_id, institution_id, enabled):
    connection = get_connection()
    ok = False

    try:
        begin(connection)
        load_actor(connection, actor_id, "ceo")

        if connection.execute(
                "UPDATE institutions SET accepts_registrations = ? "
                "WHERE institution_id = ?",
                (1 if enabled else 0, institution_id)).rowcount == 0:
            raise ValueError("University not found.")

        audit(connection, actor_id, "UNIVERSITY_REGISTRATION_TOGGLED",
              f"University ID {institution_id}: student registration "
              f"{'opened' if enabled else 'closed'}", institution_id)
        ok = True

    finally:
        finish(connection, ok)


def list_universities(status=None):
    connection = get_connection()
    try:
        sql = """
            SELECT i.institution_id, i.institution_name,
                   i.registration_number, i.status, i.official_email,
                   i.accepts_registrations, i.created_at,
                   (SELECT COUNT(*) FROM users u
                     WHERE u.institution_id = i.institution_id
                       AND u.role = 'university_admin'
                       AND u.removed_at IS NULL) AS admin_count,
                   (SELECT COUNT(*) FROM students s
                     WHERE s.institution_id = i.institution_id
                       AND s.status != 'removed') AS student_count
            FROM institutions i
        """
        params = ()
        if status:
            sql += " WHERE i.status = ?"
            params = (status,)
        sql += " ORDER BY i.institution_id DESC"
        return [dict(r) for r in connection.execute(sql, params).fetchall()]
    finally:
        connection.close()
