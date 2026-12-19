def test_qr_download(user_client):
    client = user_client

    response = client.get("/qr/ND3833")

    assert response.status_code == 200
    assert response.mimetype == "image/png"


def test_qr_rejects_empty_certificate_id(user_client):
    client = user_client

    response = client.get("/qr/%20")

    assert response.status_code == 400


def test_qr_rejects_old_certificate_format(user_client):
    client = user_client

    response = client.get("/qr/CERT-001")

    assert response.status_code == 400
