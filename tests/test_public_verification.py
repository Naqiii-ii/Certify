import io
import re
import time

import pytest

from certify.security.master_key import get_master_key
from certify.security.signatures import generate_key_pair
from certify.services import certificate_issue_service as issue
from certify.services import key_service
from certify.services.certificate_service import issue_certificate
from certify.services.dynamic_qr_service import generate_dynamic_token
from certify.services.public_verification_service import (
    verify_public,
)
from tests.conftest import (
    create_institution, create_student_record, create_user, db, login_as,
)
from tests.test_university_applications import query

_PAIR = generate_key_pair()


@pytest.fixture(autouse=True)
def fast_keys(monkeypatch):
    monkeypatch.setattr(key_service, "generate_key_pair", lambda: _PAIR)


@pytest.fixture
def world(app_db, university):
    admin = create_user("university_admin", "registrar", university)
    stu = create_user("student", "scholar", university,
                      email="scholar@example.com")
    sid = create_student_record(university, "ROLL-777", "Scholar Khan",
                                "scholar@example.com", user_id=stu)
    cid = issue.issue_pdf_certificate(admin, sid, "Bachelor of Science",
                                      "Computer Science", "2026", "3.9")
    return {"admin": admin, "uni": university, "sid": sid, "cid": cid,
            "pdf": issue.read_certificate_pdf(cid)}


def post(client, cid="", pdf=None, name="cert.pdf"):
    data = {"certificate_id": cid}
    if pdf is not None:
        data["pdf"] = (io.BytesIO(pdf), name)
    return client.post("/verify", data=data,
                       content_type="multipart/form-data")


# ------------------------------------------------ no login required

def test_public_pages_never_redirect_to_login(public_client, world):
    cid = world["cid"]
    for path in ("/verify", f"/verify/{cid}", f"/verify?certificate_id={cid}",
                 f"/dynamic-qr/{cid}", "/"):
        r = public_client.get(path)
        assert r.status_code == 200, path
    assert post(public_client, cid).status_code == 200


def test_logged_in_users_can_verify_too(world, make_client):
    c = make_client()
    login_as(c, world["admin"])
    assert b"Valid certificate" in post(c, world["cid"]).data


# ------------------------------------------------------------ outcomes

def test_valid_by_id_shows_only_minimal_fields(public_client, world):
    r = post(public_client, world["cid"])
    body = r.data.decode()
    assert "Valid certificate" in body
    for shown in ("Scholar Khan", "Bachelor of Science", "Computer Science",
                  "Approved University", "Active", world["cid"]):
        assert shown in body
    for hidden in ("ROLL-777", "scholar@example.com", "3.9", "Graduation year",
                   "Grade", "registrar"):
        assert hidden not in body
    rec = query("SELECT certificate_hash FROM certificates")[0]
    assert rec["certificate_hash"] not in body


def test_lowercase_and_spaced_input_is_normalised(public_client, world):
    r = post(public_client, "  " + world["cid"].lower() + " ")
    assert b"Valid certificate" in r.data


def test_static_qr_target_works(public_client, world):
    r = public_client.get(f"/verify/{world['cid']}")
    assert b"Valid certificate" in r.data


def test_dynamic_qr_token_works_and_bad_token_rejected(public_client, world):
    token = generate_dynamic_token(world["cid"])
    assert b"Valid certificate" in public_client.get(f"/verify-qr/{token}").data
    r = public_client.get("/verify-qr/garbage.1.2")
    assert r.status_code == 400 and b"expired or is invalid" in r.data


def test_unknown_and_malformed_ids(public_client, world):
    for bad in ("CERT-AAAAA-BBBBB-CCCCC-DDDDD", "ZZ9999", "nonsense",
                "' OR '1'='1", "x" * 5000):
        r = post(public_client, bad)
        assert r.status_code == 200 and b"Certificate not found" in r.data


def test_xss_in_id_is_escaped(public_client):
    r = public_client.get('/verify/"><script>alert(1)</script>')
    assert b"<script>alert(1)</script>" not in r.data


def test_revoked(public_client, world):
    from certify.services.revocation_service import revoke_certificate
    revoke_certificate(world["cid"], world["admin"], "Error")
    body = post(public_client, world["cid"]).data
    assert b"Revoked certificate" in body and b"Revoked" in body


@pytest.mark.parametrize("status", ["suspended", "removed", "pending",
                                    "rejected"])
def test_issuer_not_approved(public_client, world, status):
    db("UPDATE institutions SET status=?", (status,))
    body = post(public_client, world["cid"]).data
    assert b"Issuer suspended or not approved" in body
    assert b"Scholar Khan" not in body


def test_invalid_signature_when_record_altered(public_client, world):
    db("UPDATE certificates SET digital_signature=?",
       (b"\x00" * 384,))
    assert b"Invalid digital signature" in post(public_client, world["cid"]).data


def test_invalid_signature_when_fingerprint_altered(public_client, world):
    db("UPDATE certificates SET certificate_hash=?", ("0" * 64,))
    assert b"Invalid digital signature" in post(public_client, world["cid"]).data


def test_modified_when_stored_pdf_tampered(public_client, world):
    path = issue._pdf_path(world["cid"])
    blob = path.read_bytes()
    path.write_bytes(blob[:-2] + b"\x00\x00")
    assert b"Modified document" in post(public_client, world["cid"]).data


def test_missing_stored_pdf_is_modified_not_error(public_client, world):
    issue._pdf_path(world["cid"]).unlink()
    r = post(public_client, world["cid"])
    assert r.status_code == 200 and b"Modified document" in r.data


def test_revoked_key_invalidates_but_retired_key_still_verifies(
        public_client, world):
    key = query("SELECT key_id FROM issuer_keys")[0]["key_id"]
    db("UPDATE issuer_keys SET key_status='retired' WHERE key_id=?", (key,))
    assert b"Valid certificate" in post(public_client, world["cid"]).data
    db("UPDATE issuer_keys SET key_status='revoked' WHERE key_id=?", (key,))
    assert b"Invalid digital signature" in post(public_client, world["cid"]).data


def test_key_rotation_keeps_old_certificates_valid(public_client, world):
    key_service.generate_issuer_keys(world["admin"], get_master_key())
    assert query("SELECT COUNT(*) AS n FROM issuer_keys "
                 "WHERE key_status='active'")[0]["n"] == 1
    assert b"Valid certificate" in post(public_client, world["cid"]).data


def test_valid_even_if_issuing_admin_left(public_client, world):
    db("UPDATE users SET is_active=0, removed_at=CURRENT_TIMESTAMP "
       "WHERE user_id=?", (world["admin"],))
    assert b"Valid certificate" in post(public_client, world["cid"]).data


def test_student_deactivation_does_not_invalidate_certificate(public_client, world):
    db("UPDATE students SET status='removed'")
    assert b"Valid certificate" in post(public_client, world["cid"]).data


# ------------------------------------------------------ PDF upload

def test_upload_matching_pdf(public_client, world):
    r = post(public_client, world["cid"], world["pdf"])
    assert b"Valid certificate" in r.data and b"identical to the original" in r.data


def test_upload_only_finds_the_certificate(public_client, world):
    r = post(public_client, "", world["pdf"])
    assert b"Valid certificate" in r.data and world["cid"].encode() in r.data


def test_upload_modified_pdf(public_client, world):
    changed = world["pdf"] + b"\n% edited"
    r = post(public_client, world["cid"], changed)
    assert b"Modified document" in r.data and b"does not match" in r.data
    assert b"Valid certificate" not in r.data


def test_upload_only_unrelated_pdf_is_unknown(public_client, world):
    r = post(public_client, "", b"%PDF-1.4 something else entirely")
    assert b"Certificate not found" in r.data


def test_upload_with_revoked_certificate_reports_revoked(public_client, world):
    from certify.services.revocation_service import revoke_certificate
    revoke_certificate(world["cid"], world["admin"], "x")
    assert b"Revoked certificate" in post(public_client, "", world["pdf"]).data


@pytest.mark.parametrize("data,name", [
    (b"", "e.pdf"), (b"not a pdf at all", "x.pdf"),
    (b"%PDF-1.4 ok", "x.exe"), (b"%PDF-1.4 ok", "x"),
    (b"MZ\x90\x00 exe", "evil.pdf"),
    (b"%PDF-" + b"0" * (5 * 1024 * 1024 + 10), "big.pdf"),
])
def test_bad_uploads_rejected(public_client, world, data, name):
    r = post(public_client, world["cid"], data, name)
    assert r.status_code == 400
    assert b"Valid certificate" not in r.data


def test_upload_over_global_limit_is_413_not_crash(public_client, world):
    r = post(public_client, world["cid"], b"%PDF-" + b"0" * (7 * 1024 * 1024))
    assert r.status_code == 413


def test_uploaded_file_is_never_stored(public_client, world, app_db):
    before = sorted(p.name for p in app_db.rglob("*") if p.is_file())
    post(public_client, world["cid"], world["pdf"])
    after = sorted(p.name for p in app_db.rglob("*") if p.is_file())
    assert [n for n in after if n not in before and n.endswith(".pdf")] == []


# ----------------------------------------------------- legacy IDs

def test_legacy_certificate_still_verifies_with_minimal_fields(
        public_client, app_db, university):
    admin = create_user("university_admin", "legacy_admin", university)
    master = get_master_key()
    key = key_service.generate_issuer_keys(admin, master)
    priv = key_service.load_issuer_private_key(key["key_id"], master)
    cid = issue_certificate(
        {"student_name": "Old Student", "degree": "BA History",
         "institution": "Whatever", "registration_number": "SECRET-REG",
         "email": "old@student.edu", "cgpa": "3.1"},
        university, admin, key["key_id"], master, priv)
    assert re.fullmatch(r"[A-Z]{2}[0-9]{4}", cid)

    r = post(public_client, cid)
    body = r.data.decode()
    assert "Valid certificate" in body and "Old Student" in body
    assert "BA History" in body and "Approved University" in body
    for hidden in ("SECRET-REG", "old@student.edu", "3.1"):
        assert hidden not in body

    # tampered legacy record
    db("UPDATE certificates SET certificate_hash=? WHERE certificate_id=?",
       ("f" * 64, cid))
    assert b"Invalid digital signature" in post(public_client, cid).data


# ---------------------------------------------- history + rate limit

def test_history_recorded_without_storing_ip(public_client, world):
    post(public_client, world["cid"])
    public_client.get(f"/verify/{world['cid']}")
    post(public_client, "", world["pdf"])
    rows = query("SELECT * FROM verification_history ORDER BY history_id")
    assert [r["method"] for r in rows] == ["id", "qr", "upload"]
    assert all(r["outcome"] == "valid" for r in rows)
    assert all("127.0.0.1" not in (r["client_hash"] or "") for r in rows)
    assert all(len(r["client_hash"]) == 32 for r in rows)


def test_verify_is_rate_limited_per_ip(public_client, world):
    codes = [post(public_client, world["cid"]).status_code for _ in range(32)]
    assert codes[:30] == [200] * 30 and codes[30] == 429


def test_verify_post_works_without_csrf_cookie_only_with_token(make_client, world):
    c = make_client()
    r = c.post("/verify", data={"certificate_id": world["cid"]},
               skip_csrf=True)
    assert r.status_code == 400     # global CSRF still applies to POST
    assert c.get(f"/verify/{world['cid']}").status_code == 200  # GET is free


def test_direct_service_unknown(app_db):
    assert verify_public("NOPE")["outcome"] == "unknown"
    assert verify_public(None, None)["outcome"] == "unknown"


def test_homepage_links_to_public_verification(public_client):
    page = public_client.get("/").data
    assert b'href="/verify"' in page
    assert b"Register" in page and b"Login" in page
