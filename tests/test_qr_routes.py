from certify.server.app import create_app


def test_qr_route_rejects_unknown_certificate():
    client = create_app().test_client()

    response = client.get("/certificate/UNKNOWN-CERT/qr")

    assert response.status_code == 404


def test_qr_image_route_returns_png(tmp_path, monkeypatch):
    import certify.services.qr_service as qr_service

    monkeypatch.setattr(
        qr_service,
        "QR_DIRECTORY",
        tmp_path / "qr_codes"
    )

    client = create_app().test_client()

    response = client.get("/qr/ND3833")

    assert response.status_code == 200
    assert response.mimetype == "image/png"


def test_verify_by_id_route(tmp_path, monkeypatch):
    import certify.security.master_key as master_key
    import certify.server.app as app_module

    monkeypatch.setattr(
        master_key,
        "MASTER_KEY_PATH",
        tmp_path / "master.key"
    )

    monkeypatch.setattr(
        app_module,
        "verify_certificate",
        lambda certificate_id, aes_key: {
            "status": "Verified",
            "certificate": {
                "student_name": "Test Student",
                "degree": "BS Computer Science",
                "institution": "Test University"
            }
        }
    )

    client = create_app().test_client()

    response = client.post(
        "/verify",
        data={"certificate_id": "ND3833"}
    )

    assert response.status_code == 200
    assert b"Verified" in response.data
