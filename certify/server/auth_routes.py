import time

from flask import (
    flash, redirect, render_template, request, session, url_for
)

from certify.database.connection import get_connection
from certify.services.email_auth_service import (
    OtpRateLimitError,
    send_user_otp,
)
from certify.services.login_auth_service import (
    authenticate_password,
    complete_login,
    start_login_otp,
)
from certify.services.rate_limit_service import (
    clear_attempts,
    is_limited,
    record_attempt,
)
from certify.services.registration_auth_service import (
    verify_registration_email,
)
from certify.services.settings_service import get_setting
from certify.server.security import current_user

LOGIN_RESEND_COOLDOWN_SECONDS = 60
LOGIN_SESSION_SECONDS = 600
REGISTRATION_RESEND_COOLDOWN_SECONDS = 60
HOUR = 3600


def safe_next_url(value):
    """Allow only local, relative redirect targets."""
    if (
        isinstance(value, str)
        and value.startswith("/")
        and not value.startswith("//")
        and "\\" not in value
    ):
        return value
    return None


def client_ip():
    return request.remote_addr or "unknown"


def register_auth_routes(app):

    # ------------------------------------------------ registration OTP

    @app.route("/verify-registration", methods=["GET", "POST"])
    def verify_registration():
        challenge_id = session.get("pending_registration_challenge")
        user_id = session.get("pending_registration_user_id")

        if not user_id:
            flash("Please recover your pending registration first.", "error")
            return redirect(url_for("recover_registration"))

        if request.method == "POST":
            otp = request.form.get("otp", "").strip()

            if not challenge_id:
                flash("Request a verification code before entering an OTP.", "error")
                return redirect(url_for("verify_registration"))

            try:
                if verify_registration_email(challenge_id, otp):
                    message = _registration_success_message(user_id)

                    for key in ("pending_registration_challenge",
                                "pending_registration_user_id",
                                "registration_otp_sent_at"):
                        session.pop(key, None)

                    flash(message, "success")
                    return redirect(url_for("login"))

                flash("Invalid or expired verification code.", "error")

            except Exception:
                app.logger.exception("Registration verification failed.")
                flash("Verification service is temporarily unavailable.", "error")

        return render_template("verify_registration.html")

    @app.route("/resend-registration-otp", methods=["POST"])
    def resend_registration_otp():
        user_id = session.get("pending_registration_user_id")

        if not user_id:
            return redirect(url_for("register"))

        now = int(time.time())
        last_sent = session.get("registration_otp_sent_at", 0)

        if now - last_sent < REGISTRATION_RESEND_COOLDOWN_SECONDS:
            flash("Please wait before requesting another code.", "error")
            return redirect(url_for("verify_registration"))

        try:
            challenge = send_user_otp(user_id, purpose="registration")
            session["pending_registration_challenge"] = challenge["challenge_id"]
            session["registration_otp_sent_at"] = now
            flash("New verification code sent.", "success")

        except OtpRateLimitError as error:
            flash(str(error), "error")
        except Exception:
            app.logger.exception("OTP resend failed.")
            flash("Could not send verification email.", "error")

        return redirect(url_for("verify_registration"))

    @app.route("/recover-registration", methods=["GET", "POST"])
    def recover_registration():
        if request.method == "POST":
            username = request.form.get("username", "").strip()
            email = request.form.get("email", "").strip()
            ip = client_ip()

            # Same answer whether or not the details match.
            if not is_limited("recover_ip", ip, 10, HOUR):
                record_attempt("recover_ip", ip)

                try:
                    connection = get_connection()
                    try:
                        account = connection.execute(
                            """
                            SELECT user_id
                            FROM users
                            WHERE username = ? COLLATE NOCASE
                              AND email = ? COLLATE NOCASE
                              AND email_verified = 0
                              AND (
                                  is_active = 1
                                  OR EXISTS (
                                      SELECT 1 FROM university_applications a
                                      WHERE a.user_id = users.user_id
                                        AND a.status = 'awaiting_verification'
                                  )
                              )
                            """,
                            (username, email)
                        ).fetchone()
                    finally:
                        connection.close()

                    if account:
                        now = int(time.time())
                        session.clear()
                        session["pending_registration_user_id"] = account["user_id"]
                        session["registration_otp_sent_at"] = 0

                        try:
                            challenge = send_user_otp(
                                account["user_id"], purpose="registration"
                            )
                            session["pending_registration_challenge"] = (
                                challenge["challenge_id"]
                            )
                            session["registration_otp_sent_at"] = now
                        except Exception:
                            app.logger.exception(
                                "Registration recovery OTP delivery failed."
                            )

                except Exception:
                    app.logger.exception("Registration recovery failed.")

            flash(
                "If the account details match an eligible unverified account, "
                "a verification code has been sent. Please check your email.",
                "info"
            )

        return render_template("recover_registration.html")

    # ------------------------------------------------------------ login

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if current_user():
            return redirect(url_for("dashboard"))

        if request.method == "POST":
            username = request.form.get("username", "")
            password = request.form.get("password", "")

            max_failures = get_setting("login_max_failures")
            window = get_setting("login_lockout_minutes") * 60
            user_key = username.strip().lower()[:100]
            ip = client_ip()

            if (
                is_limited("login_user", user_key, max_failures, window)
                or is_limited("login_ip", ip, max_failures * 4, window)
            ):
                flash(
                    "Too many sign-in attempts. Please wait a few minutes "
                    "and try again.",
                    "error"
                )
                return render_template("login.html"), 429

            try:
                user = authenticate_password(username, password)

                if user is None:
                    record_attempt("login_user", user_key)
                    record_attempt("login_ip", ip)
                    flash(
                        "Invalid credentials, unverified email, or "
                        "account not yet approved.",
                        "error"
                    )
                    return render_template("login.html")

                clear_attempts("login_user", user_key)

                next_url = safe_next_url(session.get("next_url"))
                session.clear()
                if next_url:
                    session["next_url"] = next_url
                session["pending_login_user_id"] = user["user_id"]
                session["pending_login_started_at"] = int(time.time())

                try:
                    challenge = start_login_otp(user["user_id"])
                    session["pending_login_challenge"] = challenge["challenge_id"]
                    session["login_otp_sent_at"] = int(time.time())
                    flash("Login code sent to your registered email.", "success")
                except OtpRateLimitError as error:
                    session["login_otp_sent_at"] = int(time.time())
                    flash(str(error), "error")
                except Exception:
                    app.logger.exception("Login OTP email delivery failed.")
                    session["login_otp_sent_at"] = 0
                    flash(
                        "Could not send the login code. Please request "
                        "a new code below.",
                        "error"
                    )

                return redirect(url_for("verify_login"))

            except Exception:
                app.logger.exception("Login failed.")
                flash("Login service is temporarily unavailable.", "error")

        return render_template("login.html")

    def _login_session_expired():
        started = session.get("pending_login_started_at", 0)
        return int(time.time()) - started > LOGIN_SESSION_SECONDS

    @app.route("/verify-login", methods=["GET", "POST"])
    def verify_login():
        user_id = session.get("pending_login_user_id")

        if not user_id:
            flash("Please sign in with your password first.", "error")
            return redirect(url_for("login"))

        if _login_session_expired():
            session.clear()
            flash("Login session expired. Please sign in again.", "error")
            return redirect(url_for("login"))

        if request.method == "POST":
            challenge_id = session.get("pending_login_challenge")
            otp = request.form.get("otp", "").strip()

            if not challenge_id:
                flash("Request a login code before entering an OTP.", "error")
                return redirect(url_for("verify_login"))

            try:
                user = complete_login(user_id, challenge_id, otp)

                if user is not None:
                    next_url = safe_next_url(session.get("next_url"))
                    session.clear()
                    session["user_id"] = user["user_id"]
                    session["username"] = user["username"]
                    session["auth_started_at"] = int(time.time())
                    return redirect(next_url or url_for("dashboard"))

                flash("Invalid or expired login code.", "error")

            except Exception:
                app.logger.exception("Login OTP verification failed.")
                flash("Verification service is temporarily unavailable.", "error")

        return render_template("verify_login.html")

    @app.route("/resend-login-otp", methods=["POST"])
    def resend_login_otp():
        user_id = session.get("pending_login_user_id")

        if not user_id:
            return redirect(url_for("login"))

        if _login_session_expired():
            session.clear()
            flash("Login session expired. Please sign in again.", "error")
            return redirect(url_for("login"))

        now = int(time.time())
        last_sent = session.get("login_otp_sent_at", 0)

        if now - last_sent < LOGIN_RESEND_COOLDOWN_SECONDS:
            flash("Please wait before requesting another code.", "error")
            return redirect(url_for("verify_login"))

        try:
            challenge = start_login_otp(user_id)
            session["pending_login_challenge"] = challenge["challenge_id"]
            session["login_otp_sent_at"] = now
            flash("New login code sent.", "success")

        except OtpRateLimitError as error:
            flash(str(error), "error")
        except Exception:
            app.logger.exception("Login OTP resend failed.")
            flash("Could not send login email.", "error")

        return redirect(url_for("verify_login"))

    @app.route("/logout", methods=["POST"])
    def logout():
        session.clear()
        flash("You have been logged out.", "success")
        return redirect(url_for("login"))


def _registration_success_message(user_id):
    connection = get_connection()

    try:
        application = connection.execute(
            "SELECT status FROM university_applications WHERE user_id = ?",
            (user_id,)
        ).fetchone()
    finally:
        connection.close()

    if application is not None:
        return (
            "Email verified. Your university application has been "
            "submitted and is waiting for CEO review. You will be "
            "notified by email."
        )

    return (
        "Email verified. Your registration is waiting for approval by "
        "your university administrator."
    )
