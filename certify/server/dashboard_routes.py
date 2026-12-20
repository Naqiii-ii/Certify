from certify.services.student_service import get_student_profile
from flask import redirect, render_template, url_for

from certify.server.security import (
    current_user,
    login_required,
    student_required,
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

    @app.route("/student")
    @student_required
    def student_dashboard():
        return render_template(
            "student_dashboard.html",
            profile=get_student_profile(current_user()["user_id"])
        )
