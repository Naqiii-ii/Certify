"""One continuous run through every role using only the real web pages."""

import hashlib
import io

import pytest

from certify.scripts.create_ceo import create_ceo
from certify.security.signatures import generate_key_pair
from certify.services import key_service
from tests.conftest import full_login
from tests.test_university_applications import FORM, query

CEO_PW = "CeoPassword2026"
_PAIR = generate_key_pair()


@pytest.fixture(autouse=True)
def fast_keys(monkeypatch):
    monkeypatch.setattr(key_service, "generate_key_pair", lambda: _PAIR)


def test_complete_platform_workflow(make_client, outbox):
    # 1. CEO is created only through the setup script, then signs in.
    create_ceo("boss", "ceo@certify.example", CEO_PW, "The CEO")
    ceo = make_client()
    full_login(ceo, "boss", outbox, CEO_PW)
    assert ceo.get("/ceo").status_code == 200

    # 2. A university applies publicly and verifies the official email.
    rep = make_client()
    assert rep.post("/register/university", data=FORM).status_code == 302
    rep.post("/verify-registration", data={"otp": outbox.last("registration")})
    assert query("SELECT status FROM university_applications")[0][
        "status"] == "pending"
    # still cannot sign in
    rep.post("/login", data={"username": FORM["username"],
                             "password": FORM["password"]})
    assert rep.get("/university").status_code in (302, 403)

    # 3. CEO approves it explicitly.
    app_id = query("SELECT application_id FROM university_applications")[0][
        "application_id"]
    ceo.post(f"/ceo/applications/{app_id}/approve", data={"note": "ok"})
    assert "approved" in outbox.notifications[-1]["subject"]

    # 4. University admin signs in and registers a student on the roster.
    admin = make_client()
    full_login(admin, FORM["username"], outbox, FORM["password"])
    assert admin.get("/university").status_code == 200
    admin.post("/university/students/add", data={
        "student_number": "BSCS-25-001", "full_name": "Naqeeb Ali",
        "email": "naqeeb@student.example.edu"})

    # 5. Student registers, verifies email, university approves.
    uni_id = query("SELECT institution_id FROM institutions")[0]["institution_id"]
    student = make_client()
    student.post("/register/student", data={
        "institution_id": uni_id, "full_name": "Naqeeb Ali",
        "student_number": "BSCS-25-001",
        "email": "naqeeb@student.example.edu", "username": "naqeeb",
        "password": "StudentPass123"})
    student.post("/verify-registration",
                 data={"otp": outbox.last("registration")})
    sid = query("SELECT student_id FROM students")[0]["student_id"]
    admin.post(f"/university/students/{sid}/approve")

    # 6. Admin issues a certificate.
    r = admin.post("/university/certificates/issue", data={
        "student_id": sid, "degree": "Bachelor of Science",
        "program": "Information Security", "graduation_year": "2029",
        "grade": "3.7"}, follow_redirects=True)
    assert b"issued" in r.data
    cid = query("SELECT certificate_id FROM certificates")[0]["certificate_id"]

    # 7. Student signs in, downloads own PDF, sees QR.
    full_login(student, "naqeeb", outbox, "StudentPass123")
    pdf = student.get(f"/student/certificates/{cid}/download")
    assert pdf.status_code == 200 and pdf.data.startswith(b"%PDF")
    assert student.get(f"/student/certificates/{cid}/qr.png").status_code == 200

    # 8. Anyone (no account) verifies by ID, QR link and uploaded PDF.
    public = make_client()
    assert b"Valid certificate" in public.get(f"/verify/{cid}").data
    ok = public.post("/verify", data={
        "certificate_id": cid, "pdf": (io.BytesIO(pdf.data), "mine.pdf")},
        content_type="multipart/form-data")
    assert b"Valid certificate" in ok.data and b"identical" in ok.data
    bad = public.post("/verify", data={
        "certificate_id": cid,
        "pdf": (io.BytesIO(pdf.data.replace(b"Naqeeb", b"Hacker", 1) + b" "),
                "edited.pdf")}, content_type="multipart/form-data")
    assert b"Modified document" in bad.data

    # 9. Revocation by the university is reflected publicly.
    admin.post(f"/university/certificates/{cid}/revoke",
               data={"reason": "Degree withdrawn"})
    assert b"Revoked certificate" in public.get(f"/verify/{cid}").data

    # 10. CEO sees everything; audit trail covers the key steps.
    actions = {r["action"] for r in query("SELECT action FROM audit_logs")}
    for expected in ("CEO_CREATED", "UNIVERSITY_APPROVED", "STUDENT_ADDED",
                     "STUDENT_REGISTERED", "STUDENT_APPROVED",
                     "CERTIFICATE_ISSUED", "CERTIFICATE_REVOKED"):
        assert expected in actions
    assert cid.encode() in ceo.get("/ceo/certificates").data
    assert b"CERTIFICATE_REVOKED" in ceo.get("/ceo/audit").data
    # the university sees only its own history
    assert b"CERTIFICATE_ISSUED" in admin.get("/university/audit").data
    assert b"CEO_CREATED" not in admin.get("/university/audit").data
