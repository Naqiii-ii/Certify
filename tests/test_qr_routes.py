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


def test_verify_by_id_route(public_client):
    """A valid-format ID that was never issued is reported as not found."""
    response = public_client.post("/verify", data={"certificate_id": "ND3833"})

    assert response.status_code == 200
    assert b"Certificate not found" in response.data
