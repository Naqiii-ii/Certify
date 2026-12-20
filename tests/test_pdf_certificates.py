import hashlib

import pytest
from cryptography.hazmat.primitives import serialization

from certify.security.signatures import generate_key_pair, verify_signature
from certify.services import certificate_issue_service as issue
from certify.services import key_service
from certify.services.account_service import NotFound
from tests.conftest import (
    create_institution, create_student_record, create_user, db, login_as,
)
from tests.test_university_applications import query

_PAIR = generate_key_pair()


@pytest.fixture(autouse=True)
def fast_keys(monkeypatch):
    monkeypatch.setattr(key_service, "generate_key_pair", lambda: _PAIR)


@pytest.fixture
def setup(app_db, university):
    admin = create_user("university_admin", "registrar", university)
    stu_user = create_user("student", "scholar", university,
                           email="scholar@example.com")
    sid = create_student_record(university, "S-001", "Scholar Khan",
                                "scholar@example.com", user_id=stu_user)
    return {"admin": admin, "uni": university, "sid": sid, "stu_user": stu_user}


def issue_one(s, **kw):
    args = dict(degree="Bachelor of Science", program="Computer Science",
                graduation_year="2026", grade="3.8")
    args.update(kw)
    return issue.issue_pdf_certificate(s["admin"], s["sid"], **args)


def cert_row(cid):
    return query("SELECT * FROM certificates WHERE certificate_id=?", (cid,))[0]


def pdf_text(data):
    import io
    from pypdf import PdfReader
    return "\n".join(p.extract_text() for p in PdfReader(io.BytesIO(data)).pages)


def test_issue_creates_signed_fingerprinted_encrypted_pdf(setup):
    cid = issue_one(setup)
    assert cid.startswith("CERT-") and len(cid) == 28
    row = cert_row(cid)
    assert row["format_version"] == 2 and row["student_id"] == setup["sid"]

    pdf = issue.read_certificate_pdf(cid)
    assert pdf.startswith(b"%PDF-")
    assert hashlib.sha256(pdf).hexdigest() == row["certificate_hash"]

    key = query("SELECT public_key FROM issuer_keys WHERE key_id=?",
                (row["key_id"],))[0]["public_key"]
    public = serialization.load_pem_public_key(key.encode())
    assert verify_signature(public, row["certificate_hash"].encode("ascii"),
                            row["digital_signature"])

    # at rest: encrypted, and tampering is detected
    path = issue._pdf_path(cid)
    blob = path.read_bytes()
    assert b"%PDF" not in blob and b"Scholar" not in blob
    path.write_bytes(blob[:-1] + bytes([blob[-1] ^ 1]))
    with pytest.raises(Exception):
        issue.read_certificate_pdf(cid)


def test_pdf_contains_expected_content(setup):
    cid = issue_one(setup)
    text = pdf_text(issue.read_certificate_pdf(cid))
    for expected in ("Scholar Khan", "Bachelor of Science", "Computer Science",
                     "APPROVED UNIVERSITY", cid, "2026", "3.8"):
        assert expected in text
    assert "S-001" not in text              # no roll number on the PDF


def test_university_key_is_created_once_and_reused(setup):
    a, b = issue_one(setup), issue_one(setup)
    assert cert_row(a)["key_id"] == cert_row(b)["key_id"]
    assert query("SELECT COUNT(*) AS n FROM issuer_keys")[0]["n"] == 1
    assert a != b


def test_audit_and_merkle_recorded(setup):
    cid = issue_one(setup)
    log = query("SELECT * FROM audit_logs WHERE action='CERTIFICATE_ISSUED'")[0]
    assert log["institution_id"] == setup["uni"] and cid in log["details"]
    assert query("SELECT leaf_hash FROM merkle_records WHERE certificate_id=?",
                 (cid,))[0]["leaf_hash"] == cert_row(cid)["certificate_hash"]


@pytest.mark.parametrize("sql", [
    "UPDATE students SET registration_status='pending'",
    "UPDATE students SET registration_status='rejected'",
    "UPDATE students SET registration_status='unclaimed'",
    "UPDATE students SET status='inactive'",
    "UPDATE students SET status='removed'",
])
def test_only_approved_active_students(setup, sql):
    db(sql)
    with pytest.raises(ValueError):
        issue_one(setup)
    assert query("SELECT COUNT(*) AS n FROM certificates")[0]["n"] == 0


def test_cannot_issue_for_other_university_student(setup):
    other = create_institution(number="OTH-1", name="Other U")
    stranger = create_student_record(other, "X-1", "Stranger", "s@x.edu",
                                     registration_status="approved")
    with pytest.raises(NotFound):
        issue.issue_pdf_certificate(setup["admin"], stranger, "BS", "CS")
    assert query("SELECT COUNT(*) AS n FROM certificates")[0]["n"] == 0


def test_only_active_university_admin_can_issue(setup):
    ceo = create_user("ceo", "boss")
    for who in (ceo, setup["stu_user"], 9999):
        with pytest.raises(PermissionError):
            issue.issue_pdf_certificate(who, setup["sid"], "BS", "CS")
    db("UPDATE institutions SET status='suspended'")
    with pytest.raises(PermissionError):
        issue_one(setup)


@pytest.mark.parametrize("kw", [
    {"degree": ""}, {"program": "  "}, {"graduation_year": "abc"},
    {"graduation_year": "1800"},
])
def test_validation(setup, kw):
    with pytest.raises(ValueError):
        issue_one(setup, **kw)


def test_hostile_text_is_rendered_inert(setup):
    cid = issue_one(setup, degree="<b>BS</b>\x00\x1b[31m & <img src=x>",
                    program="A" * 400)
    text = pdf_text(issue.read_certificate_pdf(cid))
    assert "<b>BS</b>" in text          # shown literally, not interpreted
    assert "\x00" not in text and "\x1b" not in text
    assert "A" * 151 not in text         # truncated


# ------------------------------------------------------- HTTP access

def client_for(make_client, user_id):
    c = make_client()
    login_as(c, user_id)
    return c


def test_admin_issues_through_ui_and_students_list_is_scoped(setup, make_client):
    other = create_institution(number="OTH-2", name="Other U")
    create_student_record(other, "X-1", "Hidden Person", "h@x.edu",
                          registration_status="approved")
    c = client_for(make_client, setup["admin"])
    page = c.get("/university/certificates/issue")
    assert b"Scholar Khan" in page.data and b"Hidden Person" not in page.data
    r = c.post("/university/certificates/issue", data={
        "student_id": setup["sid"], "degree": "BS", "program": "CS"},
        follow_redirects=True)
    assert b"issued" in r.data
    assert query("SELECT COUNT(*) AS n FROM certificates")[0]["n"] == 1


def test_forged_student_id_via_ui_is_refused(setup, make_client):
    other = create_institution(number="OTH-3", name="Other U")
    sid = create_student_record(other, "X-1", "Hidden", "h@x.edu",
                                registration_status="approved")
    c = client_for(make_client, setup["admin"])
    c.post("/university/certificates/issue", data={
        "student_id": sid, "degree": "BS", "program": "CS"})
    assert query("SELECT COUNT(*) AS n FROM certificates")[0]["n"] == 0


def test_student_downloads_own_pdf_only(setup, make_client):
    cid = issue_one(setup)
    mine = client_for(make_client, setup["stu_user"])
    r = mine.get(f"/student/certificates/{cid}/download")
    assert r.status_code == 200 and r.mimetype == "application/pdf"
    assert r.data.startswith(b"%PDF")
    assert hashlib.sha256(r.data).hexdigest() == cert_row(cid)["certificate_hash"]
    assert "attachment" in r.headers["Content-Disposition"]
    assert mine.get(f"/student/certificates/{cid}/qr.png").data.startswith(b"\x89PNG")
    assert cid.encode() in mine.get("/student/certificates").data

    # another student of the SAME university
    u2 = create_user("student", "other_student", setup["uni"])
    create_student_record(setup["uni"], "S-002", "Other Student", "o@x.edu",
                          user_id=u2)
    theirs = client_for(make_client, u2)
    assert theirs.get(f"/student/certificates/{cid}/download").status_code == 404
    assert theirs.get(f"/student/certificates/{cid}/qr.png").status_code == 404
    assert cid.encode() not in theirs.get("/student/certificates").data


def test_downloads_denied_to_outsiders(setup, make_client, public_client):
    cid = issue_one(setup)
    other = create_institution(number="OTH-4", name="Other U")
    outsider = create_user("university_admin", "outsider", other)
    c = client_for(make_client, outsider)
    assert c.get(f"/university/certificates/{cid}/pdf").status_code == 404
    r = public_client.get(f"/student/certificates/{cid}/download")
    assert r.status_code == 302 and "/login" in r.headers["Location"]
    # a student cannot use the staff routes; staff cannot use the student route
    stu = client_for(make_client, setup["stu_user"])
    assert stu.get(f"/university/certificates/{cid}/pdf").status_code == 403
    assert stu.get(f"/ceo/certificates/{cid}/pdf").status_code == 403
    adm = client_for(make_client, setup["admin"])
    assert adm.get(f"/student/certificates/{cid}/download").status_code == 403


def test_own_admin_and_ceo_can_download(setup, make_client):
    cid = issue_one(setup)
    assert client_for(make_client, setup["admin"]).get(
        f"/university/certificates/{cid}/pdf").status_code == 200
    ceo = create_user("ceo", "boss")
    assert client_for(make_client, ceo).get(
        f"/ceo/certificates/{cid}/pdf").status_code == 200


def test_legacy_or_unknown_ids_never_download(setup, make_client):
    c = client_for(make_client, setup["stu_user"])
    for cid in ("AB1234", "CERT-NOPE", "..%2f..%2fetc", "x"):
        assert c.get(f"/student/certificates/{cid}/download").status_code == 404


def test_deactivated_student_loses_download(setup, make_client):
    cid = issue_one(setup)
    c = client_for(make_client, setup["stu_user"])
    db("UPDATE students SET status='inactive'")
    assert c.get(f"/student/certificates/{cid}/download").status_code == 404


def test_revoked_certificate_status_shown_to_student(setup, make_client):
    from certify.services.revocation_service import revoke_certificate
    cid = issue_one(setup)
    revoke_certificate(cid, setup["admin"], "Issued in error")
    assert b"revoked" in client_for(make_client, setup["stu_user"]).get(
        "/student/certificates").data
    rev = query("SELECT institution_id FROM audit_logs "
                "WHERE action='CERTIFICATE_REVOKED'")[0]
    assert rev["institution_id"] == setup["uni"]
