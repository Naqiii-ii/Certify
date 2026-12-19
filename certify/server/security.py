"""Authentication helpers shared by every route module.

Roles are always read from the database, never from the browser session.
"""

import hmac
import os
import secrets
import time
from datetime import timedelta
from functools import wraps

from flask import (
    abort, flash, g, redirect, request, session, url_for
)

from certify.database.connection import get_connection
from certify.services.settings_service import get_setting

SESSION_ABSOLUTE_SECONDS = 8 * 3600
UNSAFE_METHODS = ("POST", "PUT", "PATCH", "DELETE")


# ---------------------------------------------------------------- CSRF

def csrf_token():
    token = session.get("csrf_token")

    if not token:
        token = secrets.token_hex(32)
        session["csrf_token"] = token

    return token


def _csrf_guard():
    if request.method not in UNSAFE_METHODS:
        return

    expected = session.get("csrf_token", "")
    supplied = (
        request.form.get("csrf_token", "")
        or request.headers.get("X-CSRF-Token", "")
    )

    if not expected or not supplied or not hmac.compare_digest(
        expected, supplied
    ):
        abort(400, description="Invalid or missing security token.")


# ------------------------------------------------------------- sessions

def _session_guard():
    session.permanent = True

    if not (
        session.get("user_id")
        or session.get("pending_login_user_id")
        or session.get("pending_registration_user_id")
    ):
        return

    now = int(time.time())
    started = session.setdefault("auth_started_at", now)
    last_seen = session.get("last_seen", now)
    idle_limit = get_setting("session_idle_minutes") * 60

    if now - last_seen > idle_limit or now - started > SESSION_ABSOLUTE_SECONDS:
        had_login = bool(session.get("user_id"))
        session.clear()

        if had_login:
            flash("Your session expired. Please sign in again.", "error")
        return

    session["last_seen"] = now


def _security_headers(response):
    nonce = getattr(g, "csp_nonce", None)
    script_src = f"'self' 'nonce-{nonce}'" if nonce else "'self'"

    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "same-origin")
    response.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; img-src 'self' data:; "
        "style-src 'self' 'unsafe-inline'; "
        f"script-src {script_src}; "
        "frame-ancestors 'none'; form-action 'self'; base-uri 'none'"
    )

    if session.get("user_id"):
        response.headers["Cache-Control"] = "no-store"

    return response


def init_security(app):
    public_url = os.environ.get("CERTIFY_PUBLIC_URL", "")
    secure_cookie = (
        os.environ.get("CERTIFY_COOKIE_SECURE", "") in ("1", "true")
        or public_url.startswith("https://")
    )

    app.config.update(
        SESSION_COOKIE_NAME="certify_session",
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=secure_cookie,
        PERMANENT_SESSION_LIFETIME=timedelta(seconds=SESSION_ABSOLUTE_SECONDS),
        MAX_CONTENT_LENGTH=6 * 1024 * 1024,
    )

    @app.before_request
    def _prepare():
        g.csp_nonce = secrets.token_urlsafe(16)

    app.before_request(_session_guard)
    app.before_request(_csrf_guard)
    app.after_request(_security_headers)

    @app.context_processor
    def _inject():
        return {
            "csrf_token": csrf_token,
            "csp_nonce": getattr(g, "csp_nonce", ""),
            "current_user": current_user(),
        }


# ---------------------------------------------------------- current user

def current_user():
    """Return the signed-in user's row from the database, or None."""

    if "_current_user" in g:
        return g._current_user

    user = None
    user_id = session.get("user_id")

    if user_id:
        connection = get_connection()

        try:
            row = connection.execute(
                """
                SELECT u.user_id, u.username, u.role, u.is_active,
                       u.email, u.email_verified, u.institution_id,
                       u.can_manage_admins, u.full_name, u.removed_at,
                       i.status AS institution_status,
                       i.institution_name
                FROM users u
                LEFT JOIN institutions i
                    ON i.institution_id = u.institution_id
                WHERE u.user_id = ?
                """,
                (user_id,)
            ).fetchone()
        except Exception:
            row = None
        finally:
            connection.close()

        if row is not None and row["is_active"] and not row["removed_at"]:
            user = dict(row)

    g._current_user = user
    return user


# ----------------------------------------------------------- decorators

def _remember_destination():
    if request.method == "GET":
        target = request.path

        if request.query_string:
            target += "?" + request.query_string.decode("utf-8", "ignore")

        session["next_url"] = target


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not session.get("user_id"):
            _remember_destination()
            return redirect(url_for("login"))

        if current_user() is None:
            session.clear()
            flash("Your account is inactive or access was denied.", "error")
            return redirect(url_for("login"))

        return view(*args, **kwargs)

    return wrapped


def role_required(*roles):
    """Allow only the listed roles (checked against the database)."""

    def decorator(view):
        @login_required
        @wraps(view)
        def wrapped(*args, **kwargs):
            user = current_user()

            if user["role"] not in roles:
                abort(403)

            if user["role"] == "university_admin" and (
                user["institution_status"] != "approved"
            ):
                abort(403, description="Your university is not active.")

            return view(*args, **kwargs)

        return wrapped

    return decorator


ceo_required = role_required("ceo")
university_admin_required = role_required("university_admin")
student_required = role_required("student")
