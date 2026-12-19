import time

from flask import flash, redirect, render_template, request, session, url_for

from certify.services.rate_limit_service import (
    is_limited,
    record_attempt,
)
from certify.services.university_application_service import (
    ApplicationError,
    submit_university_application,
)

APPLICATION_IP_LIMIT = 5
HOUR = 3600


def register_registration_routes(app):

    @app.route("/register")
    def register():
        return render_template("register_choice.html")

    @app.route("/register/university", methods=["GET", "POST"])
    def register_university():
        if session.get("user_id"):
            return redirect(url_for("dashboard"))

        if request.method == "POST":
            ip = request.remote_addr or "unknown"

            if is_limited("university_apply_ip", ip, APPLICATION_IP_LIMIT, HOUR):
                flash("Too many applications from this network. "
                      "Please try again later.", "error")
                return render_template("register_university.html",
                                       form=request.form), 429

            record_attempt("university_apply_ip", ip)

            try:
                result = submit_university_application(request.form)
            except ApplicationError as error:
                flash(str(error), "error")
                return render_template("register_university.html",
                                       form=request.form)
            except Exception:
                app.logger.exception("University application failed.")
                flash("Application service is temporarily unavailable.",
                      "error")
                return render_template("register_university.html",
                                       form=request.form)

            session.clear()
            session["pending_registration_user_id"] = result["user_id"]

            if result["challenge_id"]:
                session["pending_registration_challenge"] = result["challenge_id"]
                session["registration_otp_sent_at"] = int(time.time())
                flash("Verification code sent to the official email.",
                      "success")
            else:
                session["registration_otp_sent_at"] = 0
                flash("Application saved, but the email could not be sent. "
                      "Request a verification code below.", "error")

            return redirect(url_for("verify_registration"))

        return render_template("register_university.html", form={})
