import hmac
import os
import secrets
import time
from functools import wraps

from flask import (
    Flask, abort, jsonify, render_template, request, send_file,
    redirect, url_for, session, flash
)

from certify.config import STORAGE_DIR, create_storage_directories
from certify.database.connection import get_connection
from certify.security.master_key import get_master_key
from certify.services.login_auth_service import (
    authenticate_password,
    complete_login,
    start_login_otp,
)
from certify.services.registration_service import get_approved_institutions
from certify.services.registration_auth_service import (
    register_user_with_email,
    verify_registration_email,
)
from certify.services.email_auth_service import send_user_otp
from certify.services.rbac_service import check_permission
from certify.services.institution_service import (
    create_institution_as_admin,
    get_institutions,
)
from certify.services.verification_service import verify_certificate
from certify.services.qr_service import generate_certificate_qr
from certify.services.dynamic_qr_service import (
    generate_dynamic_qr_image,
    verify_dynamic_token,
)

LOGIN_RESEND_COOLDOWN_SECONDS = 60
LOGIN_SESSION_SECONDS = 600


ALL_ROLES = ["admin", "issuer", "verifier"]


def _safe_next_url(value):
    """Allow only local, relative redirect targets."""
    if (
        isinstance(value, str)
        and value.startswith("/")
        and not value.startswith("//")
        and "\\" not in value
    ):
        return value
    return None


def _csrf_token():
    token = session.get("csrf_token")

    if not token:
        token = secrets.token_hex(32)
        session["csrf_token"] = token

    return token


def _csrf_valid():
    expected = session.get("csrf_token", "")
    supplied = request.form.get("csrf_token", "")

    return bool(expected) and hmac.compare_digest(expected, supplied)


def login_required(view):
    """Allow only authenticated, active users; guests go to /login."""

    @wraps(view)
    def wrapped(*args, **kwargs):
        user_id = session.get("user_id")

        if not user_id:
            if request.method == "GET":
                target = request.path
                if request.query_string:
                    target += "?" + request.query_string.decode("utf-8", "ignore")
                session["next_url"] = target
            return redirect(url_for("login"))

        try:
            allowed = check_permission(user_id, ALL_ROLES)
        except Exception:
            allowed = False

        if not allowed:
            session.clear()
            flash("Your account is inactive or access was denied.", "error")
            return redirect(url_for("login"))

        return view(*args, **kwargs)

    return wrapped


def admin_required(view):
    """Allow only active administrators. Role is checked in the database."""

    @wraps(view)
    def wrapped(*args, **kwargs):
        user_id = session.get("user_id")

        if not user_id:
            return redirect(url_for("login"))

        try:
            is_admin = check_permission(user_id, ["admin"])
            is_active_user = check_permission(user_id, ALL_ROLES)
        except Exception:
            is_admin = is_active_user = False

        if not is_active_user:
            session.clear()
            return redirect(url_for("login"))

        if not is_admin:
            abort(403)

        return view(*args, **kwargs)

    return wrapped


def get_session_secret():
    """Load a persistent random Flask session secret."""
    env_secret = os.environ.get("CERTIFY_SECRET_KEY")

    if env_secret:
        return env_secret

    create_storage_directories()
    secret_path = STORAGE_DIR / "session.secret"

    if not secret_path.exists():
        secret_path.write_text(secrets.token_hex(32), encoding="utf-8")

    return secret_path.read_text(encoding="utf-8").strip()


def create_app():
    app = Flask(__name__)
    app.config["SECRET_KEY"] = get_session_secret()
    app.config["SESSION_COOKIE_HTTPONLY"] = True
    app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

    @app.route("/")
    def home():
        return render_template("index.html")

    @app.route("/health")
    def health():
        return jsonify({
            "application": "CERTIFY",
            "status": "running",
            "version": "1.0.0"
        })


    @app.route("/register", methods=["GET", "POST"])
    def register():
        if session.get("user_id"):
            return redirect(url_for("dashboard"))

        institutions = get_approved_institutions()

        if request.method == "POST":
            institution_value = request.form.get("institution_id", "").strip()
            institution_id = None

            if not institution_value:
                flash("Please select an approved university.", "error")
                return render_template("register.html", institutions=institutions)

            if institution_value:
                try:
                    institution_id = int(institution_value)
                except ValueError:
                    flash("Invalid institution selection.", "error")
                    return render_template("register.html", institutions=institutions)

            try:
                result = register_user_with_email(
                    username=request.form.get("username", ""),
                    email=request.form.get("email", ""),
                    password=request.form.get("password", ""),
                    institution_id=institution_id,
                )

                session.clear()
                session["pending_registration_user_id"] = result["user_id"]

                if result["challenge_id"]:
                    session["pending_registration_challenge"] = result["challenge_id"]
                    session["registration_otp_sent_at"] = int(time.time())
                    flash("Verification code sent to your email.", "success")
                else:
                    session["registration_otp_sent_at"] = 0
                    flash(
                        "Account created, but email could not be sent. "
                        "Request a verification code below.",
                        "error"
                    )

                return redirect(url_for("verify_registration"))

            except (ValueError, RuntimeError) as error:
                flash(str(error), "error")
            except Exception:
                app.logger.exception("Registration failed.")
                flash("Registration service is temporarily unavailable.", "error")

        return render_template("register.html", institutions=institutions)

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
                    session.pop("pending_registration_challenge", None)
                    session.pop("pending_registration_user_id", None)
                    session.pop("registration_otp_sent_at", None)
                    flash("Email verified. You can now log in.", "success")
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

        if now - last_sent < 60:
            flash("Please wait before requesting another code.", "error")
            return redirect(url_for("verify_registration"))

        try:
            challenge = send_user_otp(user_id, purpose="registration")
            session["pending_registration_challenge"] = challenge["challenge_id"]
            session["registration_otp_sent_at"] = now
            flash("New verification code sent.", "success")

        except Exception:
            app.logger.exception("OTP resend failed.")
            flash("Could not send verification email.", "error")

        return redirect(url_for("verify_registration"))

    @app.route("/recover-registration", methods=["GET", "POST"])
    def recover_registration():
        if request.method == "POST":
            username = request.form.get("username", "").strip()
            email = request.form.get("email", "").strip()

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
                          AND is_active = 1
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
                            account["user_id"],
                            purpose="registration"
                        )
                        session["pending_registration_challenge"] = challenge["challenge_id"]
                        session["registration_otp_sent_at"] = now
                    except Exception:
                        app.logger.exception("Registration recovery OTP delivery failed.")

            except Exception:
                app.logger.exception("Registration recovery failed.")

            flash(
                "If the account details match an eligible unverified account, "
                "a verification code has been sent. Please check your email.",
                "info"
            )

        return render_template("recover_registration.html")

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if session.get("user_id"):
            return redirect(url_for("dashboard"))

        if request.method == "POST":
            username = request.form.get("username", "")
            password = request.form.get("password", "")

            try:
                user = authenticate_password(username, password)

                if user is None:
                    flash(
                        "Invalid credentials, unverified email, or "
                        "institution approval pending.",
                        "error"
                    )
                    return render_template("login.html")

                next_url = _safe_next_url(session.get("next_url"))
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
                    next_url = _safe_next_url(session.get("next_url"))
                    session.clear()
                    session["user_id"] = user["user_id"]
                    session["username"] = user["username"]
                    session["role"] = user["role"]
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

        except Exception:
            app.logger.exception("Login OTP resend failed.")
            flash("Could not send login email.", "error")

        return redirect(url_for("verify_login"))

    @app.route("/dashboard")
    def dashboard():
        user_id = session.get("user_id")
        role = session.get("role")

        if not user_id:
            # Keep any pending login/registration state intact.
            return redirect(url_for("login"))

        if role not in ("admin", "issuer", "verifier"):
            session.clear()
            return redirect(url_for("login"))

        try:
            if not check_permission(user_id, [role]):
                session.clear()
                flash("Your account is inactive or access was denied.", "error")
                return redirect(url_for("login"))
        except Exception:
            app.logger.exception("Dashboard authorization failed.")
            session.clear()
            return redirect(url_for("login"))

        return render_template(
            "dashboard.html",
            username=session.get("username"),
            role=role,
            is_admin=(role == "admin")
        )

    @app.route("/logout", methods=["POST"])
    def logout():
        session.clear()
        flash("You have been logged out.", "success")
        return redirect(url_for("login"))

    @app.route("/admin/universities/new", methods=["GET", "POST"])
    @admin_required
    def create_university():
        if request.method == "POST":
            if not _csrf_valid():
                abort(400)

            try:
                create_institution_as_admin(
                    session["user_id"],
                    request.form.get("institution_name", ""),
                    request.form.get("registration_number", ""),
                )
                flash("University created and approved.", "success")
                return redirect(url_for("create_university"))

            except ValueError as error:
                flash(str(error), "error")
            except PermissionError:
                abort(403)
            except Exception:
                app.logger.exception("University creation failed.")
                flash("University service is temporarily unavailable.", "error")

        return render_template(
            "create_university.html",
            institutions=get_institutions(),
            csrf_token=_csrf_token()
        )

    @app.route("/verify", methods=["GET", "POST"])
    @login_required
    def verify():
        result = None
        certificate_id = request.args.get("certificate_id", "").strip()

        if request.method == "POST":
            certificate_id = request.form.get(
                "certificate_id", ""
            ).strip()

            if not certificate_id:
                result = {"status": "Please enter a Certificate ID."}
            else:
                try:
                    result = verify_certificate(
                        certificate_id,
                        get_master_key()
                    )
                except Exception:
                    app.logger.exception("Certificate verification failed.")
                    result = {"status": "Verification service error."}

        return render_template(
            "verify.html",
            result=result,
            certificate_id=certificate_id
        )

    @app.route("/qr/<certificate_id>")
    @login_required
    def download_qr(certificate_id):
        try:
            file_path = generate_certificate_qr(certificate_id)

            return send_file(
                file_path,
                mimetype="image/png",
                as_attachment=True,
                download_name=f"{certificate_id}.png"
            )
        except ValueError:
            return jsonify({"error": "Invalid Certificate ID."}), 400

    @app.route("/dynamic-qr/<certificate_id>")
    @login_required
    def dynamic_qr(certificate_id):
        try:
            image = generate_dynamic_qr_image(
                certificate_id,
                request.host_url
            )

            response = send_file(image, mimetype="image/png")
            response.headers["Cache-Control"] = (
                "no-store, no-cache, must-revalidate"
            )
            return response

        except ValueError:
            return jsonify({"error": "Invalid Certificate ID."}), 400

    @app.route("/verify-qr/<token>")
    @login_required
    def verify_qr(token):
        certificate_id = verify_dynamic_token(token)

        if certificate_id is None:
            result = {
                "status": "QR Code expired or invalid. Please scan the latest QR code."
            }
        else:
            try:
                result = verify_certificate(
                    certificate_id,
                    get_master_key()
                )
            except Exception:
                app.logger.exception("QR verification failed.")
                result = {"status": "Verification service error."}

        return render_template(
            "verify.html",
            result=result,
            certificate_id=certificate_id or ""
        )

    return app
