from certify.services import dynamic_qr_service


def test_expired_dynamic_token_is_rejected(monkeypatch):
    monkeypatch.setattr(dynamic_qr_service.time, "time", lambda: 1000)

    token = dynamic_qr_service.generate_dynamic_token("ND3833")

    monkeypatch.setattr(dynamic_qr_service.time, "time", lambda: 1031)

    assert dynamic_qr_service.verify_dynamic_token(token) is None
