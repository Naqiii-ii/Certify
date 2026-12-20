import os
import secrets

from flask import Flask, jsonify, render_template

from certify.config import STORAGE_DIR, create_storage_directories
from certify.server.auth_routes import register_auth_routes
from certify.server.ceo_routes import register_ceo_routes
from certify.server.certificate_routes import register_certificate_routes
from certify.server.dashboard_routes import register_dashboard_routes
from certify.server.university_routes import register_university_routes
from certify.server.public_routes import register_public_routes
from certify.server.registration_routes import register_registration_routes
from certify.server.security import init_security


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
    init_security(app)

    @app.route("/")
    def home():
        return render_template("index.html")

    @app.route("/health")
    def health():
        return jsonify({
            "application": "CERTIFY",
            "status": "running",
            "version": "2.0.0"
        })

    register_registration_routes(app)
    register_auth_routes(app)
    register_dashboard_routes(app)
    register_ceo_routes(app)
    register_university_routes(app)
    register_certificate_routes(app)
    register_public_routes(app)

    @app.errorhandler(400)
    def bad_request(error):
        return render_template(
            "error.html", code=400, title="Request Rejected",
            message=getattr(error, "description", None)
            or "The request could not be processed."
        ), 400

    @app.errorhandler(403)
    def forbidden(error):
        return render_template(
            "error.html", code=403, title="Access Forbidden",
            message="You do not have permission to open this page."
        ), 403

    @app.errorhandler(404)
    def not_found(error):
        return render_template(
            "error.html", code=404, title="Page Not Found",
            message="The page you requested does not exist."
        ), 404

    @app.errorhandler(413)
    def too_large(error):
        return render_template(
            "error.html", code=413, title="File Too Large",
            message="The uploaded file is too large."
        ), 413

    @app.errorhandler(429)
    def too_many(error):
        return render_template(
            "error.html", code=429, title="Too Many Requests",
            message="Please slow down and try again shortly."
        ), 429

    return app
