from flask import abort, flash, redirect, render_template, request, url_for

from certify.database.connection import get_connection
from certify.server.security import ceo_required, current_user
from certify.services import account_service, ceo_service
from certify.services.audit_service import list_audit_logs
from certify.services.certificate_query_service import list_certificates
from certify.services.institution_service import create_institution_as_ceo
from certify.services.revocation_service import revoke_certificate
from certify.services.settings_service import (
    SETTING_LABELS, get_all_settings, update_setting,
)

_USER_ERRORS = (PermissionError, ValueError, LookupError)


def _int_or_none(value):
    try:
        return int(value) if value not in (None, "") else None
    except ValueError:
        return None


def register_ceo_routes(app):

    def run(action, success, *args, **kwargs):
        """Call a service function; show its message instead of a crash."""
        try:
            action(*args, **kwargs)
            flash(success, "success")
            return True
        except _USER_ERRORS as error:
            flash(str(error), "error")
        except Exception:
            app.logger.exception("CEO action failed.")
            flash("The action could not be completed.", "error")
        return False

    def back(endpoint, **values):
        return redirect(url_for(endpoint, **values))

    @app.route("/ceo")
    @ceo_required
    def ceo_dashboard():
        connection = get_connection()
        try:
            def count(sql):
                return connection.execute(sql).fetchone()[0]

            stats = {
                "pending_applications": count(
                    "SELECT COUNT(*) FROM university_applications "
                    "WHERE status = 'pending'"),
                "universities": count(
                    "SELECT COUNT(*) FROM institutions "
                    "WHERE status = 'approved'"),
                "admins": count(
                    "SELECT COUNT(*) FROM users WHERE role = "
                    "'university_admin' AND is_active = 1"),
                "students": count(
                    "SELECT COUNT(*) FROM students "
                    "WHERE status = 'active'"),
                "certificates": count("SELECT COUNT(*) FROM certificates"),
                "revoked": count(
                    "SELECT COUNT(*) FROM certificates "
                    "WHERE status = 'revoked'"),
            }
        finally:
            connection.close()
        return render_template("ceo/overview.html", stats=stats)

    # ------------------------------------------------ applications
    @app.route("/ceo/applications")
    @ceo_required
    def ceo_applications():
        status = request.args.get("status") or None
        if status not in (None, "pending", "approved", "rejected",
                          "awaiting_verification"):
            status = None
        return render_template(
            "ceo/applications.html",
            applications=ceo_service.list_applications(status),
            status=status)

    @app.route("/ceo/applications/<int:application_id>/<decision>",
               methods=["POST"])
    @ceo_required
    def ceo_review_application(application_id, decision):
        if decision not in ("approve", "reject"):
            abort(404)
        fn = (ceo_service.approve_application if decision == "approve"
              else ceo_service.reject_application)
        run(fn, f"Application {decision}d.", current_user()["user_id"],
            application_id, request.form.get("note", ""))
        return back("ceo_applications")

    # ------------------------------------------------ universities
    @app.route("/ceo/universities")
    @ceo_required
    def ceo_universities():
        return render_template("ceo/universities.html",
                               universities=ceo_service.list_universities())

    @app.route("/ceo/universities/create", methods=["POST"])
    @ceo_required
    def ceo_create_university():
        run(create_institution_as_ceo, "University created.",
            current_user()["user_id"], request.form.get("name", ""),
            request.form.get("registration_number", ""))
        return back("ceo_universities")

    @app.route("/ceo/universities/<int:institution_id>/<action>",
               methods=["POST"])
    @ceo_required
    def ceo_university_action(institution_id, action):
        if action not in ("suspend", "reactivate", "remove"):
            abort(404)
        run(ceo_service.set_university_status, f"University {action}d.",
            current_user()["user_id"], institution_id, action)
        return back("ceo_universities")

    @app.route("/ceo/universities/<int:institution_id>/registrations",
               methods=["POST"])
    @ceo_required
    def ceo_university_registrations(institution_id):
        enabled = request.form.get("enabled") == "1"
        run(ceo_service.set_accepts_registrations,
            "Student registration setting saved.",
            current_user()["user_id"], institution_id, enabled)
        return back("ceo_universities")

    # ------------------------------------------------ admins
    @app.route("/ceo/admins")
    @ceo_required
    def ceo_admins():
        return render_template(
            "ceo/admins.html",
            admins=account_service.list_admins(current_user()["user_id"]),
            universities=ceo_service.list_universities("approved"))

    @app.route("/ceo/admins/create", methods=["POST"])
    @ceo_required
    def ceo_create_admin():
        f = request.form
        run(account_service.create_university_admin,
            "Administrator created. They must verify their email from the "
            "'recover registration' page before signing in.",
            current_user()["user_id"], _int_or_none(f.get("institution_id")),
            f.get("username"), f.get("email"), f.get("full_name"),
            f.get("password"), f.get("can_manage_admins") == "1")
        return back("ceo_admins")

    @app.route("/ceo/admins/<int:user_id>/permission", methods=["POST"])
    @ceo_required
    def ceo_admin_permission(user_id):
        run(account_service.set_can_manage_admins, "Permission updated.",
            current_user()["user_id"], user_id,
            request.form.get("allowed") == "1")
        return back("ceo_admins")

    @app.route("/ceo/admins/<int:user_id>/<action>", methods=["POST"])
    @ceo_required
    def ceo_admin_action(user_id, action):
        if action not in account_service.ACTIONS:
            abort(404)
        run(account_service.set_admin_status, f"Administrator {action}d.",
            current_user()["user_id"], user_id, action)
        return back("ceo_admins")

    # ------------------------------------------------ students
    @app.route("/ceo/students")
    @ceo_required
    def ceo_students():
        institution_id = _int_or_none(request.args.get("institution_id"))
        return render_template(
            "ceo/students.html",
            students=account_service.list_students(
                current_user()["user_id"], institution_id),
            universities=ceo_service.list_universities(),
            institution_id=institution_id)

    @app.route("/ceo/students/<int:student_id>/<action>", methods=["POST"])
    @ceo_required
    def ceo_student_action(student_id, action):
        if action not in account_service.ACTIONS:
            abort(404)
        run(account_service.set_student_status, f"Student {action}d.",
            current_user()["user_id"], student_id, action)
        return back("ceo_students")

    # ------------------------------------------------ certificates
    @app.route("/ceo/certificates")
    @ceo_required
    def ceo_certificates():
        institution_id = _int_or_none(request.args.get("institution_id"))
        return render_template(
            "ceo/certificates.html",
            certificates=list_certificates(
                current_user()["user_id"], institution_id),
            universities=ceo_service.list_universities(),
            institution_id=institution_id)

    @app.route("/ceo/certificates/<certificate_id>/revoke", methods=["POST"])
    @ceo_required
    def ceo_revoke_certificate(certificate_id):
        run(revoke_certificate, "Certificate revoked.", certificate_id,
            current_user()["user_id"], request.form.get("reason", ""))
        return back("ceo_certificates")

    # ------------------------------------------------ audit + settings
    @app.route("/ceo/audit")
    @ceo_required
    def ceo_audit():
        page = max(1, _int_or_none(request.args.get("page")) or 1)
        institution_id = _int_or_none(request.args.get("institution_id"))
        action = (request.args.get("action") or "").strip()[:60] or None
        logs = list_audit_logs(
            current_user()["user_id"], institution_id, action,
            limit=100, offset=(page - 1) * 100)
        return render_template(
            "ceo/audit.html", logs=logs, page=page,
            universities=ceo_service.list_universities(),
            institution_id=institution_id, action=action or "")

    @app.route("/ceo/settings", methods=["GET", "POST"])
    @ceo_required
    def ceo_settings():
        if request.method == "POST":
            key = request.form.get("key", "")
            if key not in SETTING_LABELS:
                abort(400)
            run(update_setting, "Setting saved.",
                current_user()["user_id"], key, request.form.get("value"))
            return back("ceo_settings")
        return render_template("ceo/settings.html",
                               settings=get_all_settings(),
                               labels=SETTING_LABELS)
