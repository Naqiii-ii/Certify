import certify.security.master_key as master_key


def test_verification_page_opens(public_client):
    client = public_client

    response = client.get("/verify")

    assert response.status_code == 200
    assert b"Verify a Certificate" in response.data


def test_empty_certificate_id_is_rejected(public_client):
    client = public_client

    response = client.post(
        "/verify",
        data={"certificate_id": ""}
    )

    assert response.status_code == 200
    assert b"Please enter a Certificate ID." in response.data


def test_unknown_certificate_returns_not_found(public_client, tmp_path, monkeypatch):
    monkeypatch.setattr(
        master_key,
        "MASTER_KEY_PATH",
        tmp_path / "master.key"
    )

    client = public_client

    response = client.post(
        "/verify",
        data={"certificate_id": "UNKNOWN-CERT-001"}
    )

    assert response.status_code == 200
    assert b"Not Found" in response.data
