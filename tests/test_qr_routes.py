def test_qr_route_rejects_unknown_certificate(public_client):
    client = public_client

    response = client.get("/certificate/UNKNOWN-CERT/qr")

    assert response.status_code == 404


def test_qr_image_route_returns_png(public_client, tmp_path, monkeypatch):
    import certify.services.qr_service as qr_service

    monkeypatch.setattr(
        qr_service,
        "QR_DIRECTORY",
        tmp_path / "qr_codes"
    )

    client = public_client

    response = client.get("/qr/ND3833")

    assert response.status_code == 200
    assert response.mimetype == "image/png"


def test_verify_by_id_route(public_client, tmp_path, monkeypatch):
    import certify.security.master_key as master_key
    import certify.server.public_routes as app_module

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

    client = public_client

    response = client.post(
        "/verify",
        data={"certificate_id": "ND3833"}
    )

    assert response.status_code == 200
    assert b"Verified" in response.data
