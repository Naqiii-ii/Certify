from flask import render_template


def register_registration_routes(app):

    @app.route("/register")
    def register():
        return render_template("register_choice.html")
