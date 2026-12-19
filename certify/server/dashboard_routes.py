from flask import redirect, render_template, url_for

from certify.server.security import (
    ceo_required,
    current_user,
    login_required,
    student_required,
    university_admin_required,
)

DASHBOARD_ENDPOINTS = {
    "ceo": "ceo_dashboard",
    "university_admin": "university_dashboard",
    "student": "student_dashboard",
}


def register_dashboard_routes(app):

    @app.route("/dashboard")
    @login_required
    def dashboard():
        return redirect(url_for(DASHBOARD_ENDPOINTS[current_user()["role"]]))

    @app.route("/ceo")
    @ceo_required
    def ceo_dashboard():
        return render_template(
            "placeholder_dashboard.html", title="CEO Dashboard"
        )

    @app.route("/university")
    @university_admin_required
    def university_dashboard():
        return render_template(
            "placeholder_dashboard.html", title="University Admin Dashboard"
        )

    @app.route("/student")
    @student_required
    def student_dashboard():
        return render_template(
            "placeholder_dashboard.html", title="Student Dashboard"
        )
