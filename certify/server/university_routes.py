from flask import abort, flash, redirect, render_template, request, url_for

from certify.database.connection import get_connection
from certify.server.security import current_user, university_admin_required
from certify.services import account_service, student_service
from certify.services.audit_service import list_audit_logs
from certify.services.certificate_query_service import list_certificates
from certify.services.revocation_service import revoke_certificate

_USER_ERRORS = (PermissionError, ValueError, LookupError)


def register_university_routes(app):

    def me():
        return current_user()["user_id"]

    def run(action, success, *args, **kwargs):
        try:
            action(*args, **kwargs)
            flash(success, "success")
            return True
        except _USER_ERRORS as error:
            flash(str(error), "error")
        except Exception:
            app.logger.exception("University admin action failed.")
            flash("The action could not be completed.", "error")
        return False

    def back(endpoint):
        return redirect(url_for(endpoint))

    def require_admin_manager():
        if not current_user()["can_manage_admins"]:
            abort(403)

    @app.route("/university")
    @university_admin_required
    def university_dashboard():
        inst = current_user()["institution_id"]
        connection = get_connection()
        try:
            def count(sql):
                return connection.execute(sql, (inst,)).fetchone()[0]

            stats = {
                "pending": count("SELECT COUNT(*) FROM students WHERE "
                                 "institution_id = ? AND "
                                 "registration_status = 'pending'"),
                "students": count("SELECT COUNT(*) FROM students WHERE "
                                  "institution_id = ? AND status = 'active' "
                                  "AND registration_status = 'approved'"),
                "certificates": count("SELECT COUNT(*) FROM certificates "
                                      "WHERE institution_id = ?"),
                "revoked": count("SELECT COUNT(*) FROM certificates WHERE "
                                 "institution_id = ? AND status = 'revoked'"),
            }
        finally:
            connection.close()
        return render_template("university/overview.html", stats=stats,
                               profile=account_service.get_university_profile(me()))

    @app.route("/university/profile", methods=["GET", "POST"])
    @university_admin_required
    def university_profile():
        if request.method == "POST":
            f = request.form
            run(account_service.update_university_profile, "Profile saved.",
                me(), f.get("contact_phone"), f.get("address"),
                f.get("website"), f.get("description"))
            return back("university_profile")
        return render_template("university/profile.html",
                               profile=account_service.get_university_profile(me()))

    # ---------------------------------------------------- students
    @app.route("/university/students")
    @university_admin_required
    def university_students():
        return render_template("university/students.html",
                               students=account_service.list_students(me()))

    @app.route("/university/students/add", methods=["POST"])
    @university_admin_required
    def university_add_student():
        f = request.form
        run(student_service.add_student, "Student added to the roster.",
            me(), f.get("student_number"), f.get("full_name"), f.get("email"))
        return back("university_students")

    @app.route("/university/students/import", methods=["POST"])
    @university_admin_required
    def university_import_students():
        upload = request.files.get("file")
        if upload is None or not upload.filename:
            flash("Choose a CSV file.", "error")
            return back("university_students")
        try:
            result = student_service.import_students_csv(
                me(), upload.read(student_service.MAX_CSV_BYTES + 1))
            flash(f"{result['added']} students added, "
                  f"{len(result['skipped'])} skipped.", "success")
        except _USER_ERRORS as error:
            flash(str(error), "error")
        return back("university_students")

    @app.route("/university/students/<int:student_id>/<action>",
               methods=["POST"])
    @university_admin_required
    def university_student_action(student_id, action):
        if action in ("approve", "reject"):
            run(student_service.review_student, f"Student {action}d.",
                me(), student_id, action == "approve",
                request.form.get("note", ""))
            return back("university_requests")
        if action not in account_service.ACTIONS:
            abort(404)
        run(account_service.set_student_status, f"Student {action}d.",
            me(), student_id, action)
        return back("university_students")

    @app.route("/university/requests")
    @university_admin_required
    def university_requests():
        return render_template(
            "university/requests.html",
            students=account_service.list_students(
                me(), registration_status="pending"))

    # ------------------------------------------------------ admins
    @app.route("/university/admins")
    @university_admin_required
    def university_admins():
        require_admin_manager()
        return render_template("university/admins.html",
                               admins=account_service.list_admins(me()),
                               me=me())

    @app.route("/university/admins/create", methods=["POST"])
    @university_admin_required
    def university_create_admin():
        require_admin_manager()
        f = request.form
        run(account_service.create_university_admin,
            "Administrator created. They must verify their email from the "
            "'recover registration' page before signing in.",
            me(), current_user()["institution_id"], f.get("username"),
            f.get("email"), f.get("full_name"), f.get("password"))
        return back("university_admins")

    @app.route("/university/admins/<int:user_id>/<action>", methods=["POST"])
    @university_admin_required
    def university_admin_action(user_id, action):
        require_admin_manager()
        if action not in account_service.ACTIONS:
            abort(404)
        run(account_service.set_admin_status, f"Administrator {action}d.",
            me(), user_id, action)
        return back("university_admins")

    # --------------------------------------------- certificates/audit
    @app.route("/university/certificates")
    @university_admin_required
    def university_certificates():
        return render_template("university/certificates.html",
                               certificates=list_certificates(me()))

    @app.route("/university/certificates/<certificate_id>/revoke",
               methods=["POST"])
    @university_admin_required
    def university_revoke_certificate(certificate_id):
        run(revoke_certificate, "Certificate revoked.", certificate_id,
            me(), request.form.get("reason", ""))
        return back("university_certificates")

    @app.route("/university/audit")
    @university_admin_required
    def university_audit():
        try:
            page = max(1, int(request.args.get("page", "1")))
        except ValueError:
            page = 1
        action = (request.args.get("action") or "").strip()[:60] or None
        logs = list_audit_logs(me(), action=action, limit=100,
                               offset=(page - 1) * 100)
        return render_template("university/audit.html", logs=logs,
                               page=page, action=action or "")
