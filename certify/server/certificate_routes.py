from flask import (
    Response, abort, flash, redirect, render_template, request, url_for,
)

from certify.server.security import (
    ceo_required, current_user, login_required, student_required,
    university_admin_required,
)
from certify.services import certificate_issue_service as issue
from certify.services.pdf_certificate_service import qr_png_bytes


def register_certificate_routes(app):

    def me():
        return current_user()["user_id"]

    def send_pdf(certificate_id):
        # Authorisation happens in get_certificate_for_actor (DB-derived).
        if issue.get_certificate_for_actor(me(), certificate_id) is None:
            abort(404)
        try:
            data = issue.read_certificate_pdf(certificate_id)
        except FileNotFoundError:
            abort(404)
        return Response(data, mimetype="application/pdf", headers={
            "Content-Disposition":
                f'attachment; filename="certificate-{certificate_id}.pdf"',
            "Cache-Control": "no-store",
        })

    # ------------------------------------------------ university admin
    @app.route("/university/certificates/issue", methods=["GET", "POST"])
    @university_admin_required
    def university_issue_certificate():
        if request.method == "POST":
            f = request.form
            try:
                student_id = int(f.get("student_id", ""))
                certificate_id = issue.issue_pdf_certificate(
                    me(), student_id, f.get("degree"), f.get("program"),
                    f.get("graduation_year"), f.get("grade"),
                    base_url=request.host_url)
                flash(f"Certificate {certificate_id} issued.", "success")
                return redirect(url_for("university_certificates"))
            except (PermissionError, ValueError, LookupError) as error:
                flash(str(error) or "Select a student.", "error")
            except Exception:
                app.logger.exception("Certificate issuance failed.")
                flash("The certificate could not be issued.", "error")

        return render_template(
            "university/issue.html",
            students=issue.list_issuable_students(me()), form=request.form)

    @app.route("/university/certificates/<certificate_id>/pdf")
    @university_admin_required
    def university_certificate_pdf(certificate_id):
        return send_pdf(certificate_id)

    # ------------------------------------------------------------- CEO
    @app.route("/ceo/certificates/<certificate_id>/pdf")
    @ceo_required
    def ceo_certificate_pdf(certificate_id):
        return send_pdf(certificate_id)

    # --------------------------------------------------------- student
    @app.route("/student/certificates")
    @student_required
    def student_certificates():
        return render_template(
            "student_certificates.html",
            certificates=issue.list_student_certificates(me()))

    @app.route("/student/certificates/<certificate_id>/download")
    @student_required
    def student_certificate_download(certificate_id):
        return send_pdf(certificate_id)

    @app.route("/student/certificates/<certificate_id>/qr.png")
    @student_required
    def student_certificate_qr(certificate_id):
        if issue.get_certificate_for_actor(me(), certificate_id) is None:
            abort(404)
        png = qr_png_bytes(issue.verification_url(
            certificate_id, request.host_url))
        return Response(png, mimetype="image/png",
                        headers={"Cache-Control": "no-store"})
