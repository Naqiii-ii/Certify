from flask import Flask, jsonify, render_template, request, send_file

from certify.security.master_key import get_master_key
from certify.services.verification_service import verify_certificate
from certify.services.qr_service import generate_certificate_qr
from certify.services.dynamic_qr_service import (
    generate_dynamic_qr_image,
    verify_dynamic_token,
)


def create_app():
    app = Flask(__name__)
    app.config["SECRET_KEY"] = "development-only-change-this-key"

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

    @app.route("/verify", methods=["GET", "POST"])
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
    def dynamic_qr(certificate_id):
        try:
            image = generate_dynamic_qr_image(
                certificate_id,
                request.host_url
            )

            response = send_file(image, mimetype="image/png")
            response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate"
            return response

        except ValueError:
            return jsonify({"error": "Invalid Certificate ID."}), 400

    @app.route("/verify-qr/<token>")
    def verify_qr(token):
        certificate_id = verify_dynamic_token(token)

        if certificate_id is None:
            result = {"status": "QR Code expired or invalid. Please scan the latest QR code."}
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
