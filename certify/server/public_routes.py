"""Public pages: NO login, NO university affiliation required."""

from flask import jsonify, render_template, request, send_file

from certify.services.dynamic_qr_service import (
    generate_dynamic_qr_image,
    verify_dynamic_token,
)
from certify.services.public_verification_service import (
    MAX_PDF_BYTES,
    UNKNOWN,
    UploadError,
    record_verification,
    validate_pdf_upload,
    verify_public,
)
from certify.services.qr_service import generate_certificate_qr
from certify.services.rate_limit_service import is_limited, record_attempt

VERIFY_LIMIT_PER_MINUTE = 30


def register_public_routes(app):

    def check(certificate_id, pdf_bytes, method):
        """Run a verification, record it, and never leak internals."""
        ip = request.remote_addr or "unknown"
        try:
            result = verify_public(certificate_id, pdf_bytes)
            record_verification(result["certificate_id"] or
                                (certificate_id or "")[:40],
                                result["outcome"], method, ip)
            return result
        except Exception:
            app.logger.exception("Certificate verification failed.")
            return {"outcome": "error", "label": "Verification unavailable",
                    "message": "The verification service is temporarily "
                               "unavailable. Please try again.",
                    "ok": False, "certificate": None, "uploaded": None,
                    "certificate_id": None}

    def throttled():
        ip = request.remote_addr or "unknown"
        if is_limited("verify_ip", ip, VERIFY_LIMIT_PER_MINUTE, 60):
            return True
        record_attempt("verify_ip", ip)
        return False

    def page(result=None, certificate_id="", error=None, status=200):
        return render_template("verify.html", result=result, error=error,
                               certificate_id=certificate_id,
                               max_mb=MAX_PDF_BYTES // (1024 * 1024)), status

    @app.route("/verify", methods=["GET", "POST"])
    def verify():
        if request.method == "GET":
            certificate_id = request.args.get("certificate_id", "").strip()[:60]
            if not certificate_id:
                return page()
            if throttled():
                return page(error="Too many requests. Please wait a minute.",
                            status=429, certificate_id=certificate_id)
            return page(check(certificate_id, None, "id"), certificate_id)

        certificate_id = request.form.get("certificate_id", "").strip()[:60]
        upload = request.files.get("pdf")
        has_file = upload is not None and bool(upload.filename)

        if not certificate_id and not has_file:
            return page(error="Enter a Certificate ID or upload the "
                              "certificate PDF.", status=400)
        if throttled():
            return page(error="Too many requests. Please wait a minute.",
                        status=429, certificate_id=certificate_id)

        pdf_bytes = None
        if has_file:
            try:
                pdf_bytes = validate_pdf_upload(
                    upload.filename, upload.read(MAX_PDF_BYTES + 1))
            except UploadError as error:
                return page(error=str(error), status=400,
                            certificate_id=certificate_id)

        return page(check(certificate_id or None, pdf_bytes,
                          "upload" if has_file else "id"), certificate_id)

    @app.route("/verify/<certificate_id>")
    def verify_by_id(certificate_id):
        """Target of the static QR code printed on certificates."""
        if throttled():
            return page(error="Too many requests. Please wait a minute.",
                        status=429)
        return page(check(certificate_id[:60], None, "qr"),
                    certificate_id[:60])

    @app.route("/verify-qr/<token>")
    def verify_qr(token):
        if throttled():
            return page(error="Too many requests. Please wait a minute.",
                        status=429)
        certificate_id = verify_dynamic_token(token)
        if certificate_id is None:
            return page(error="This QR code has expired or is invalid. "
                              "Please scan the latest QR code.", status=400)
        return page(check(certificate_id, None, "qr"), certificate_id)

    @app.route("/qr/<certificate_id>")
    def download_qr(certificate_id):
        try:
            file_path = generate_certificate_qr(certificate_id)
            return send_file(file_path, mimetype="image/png",
                             as_attachment=True,
                             download_name=f"{certificate_id}.png")
        except ValueError:
            return jsonify({"error": "Invalid Certificate ID."}), 400

    @app.route("/dynamic-qr/<certificate_id>")
    def dynamic_qr(certificate_id):
        try:
            image = generate_dynamic_qr_image(certificate_id, request.host_url)
            response = send_file(image, mimetype="image/png")
            response.headers["Cache-Control"] = (
                "no-store, no-cache, must-revalidate")
            return response
        except ValueError:
            return jsonify({"error": "Invalid Certificate ID."}), 400
