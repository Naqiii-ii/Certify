import html
import io

import pytest

import certify.database.connection as db_connection
import certify.server.app as app_module
from certify.services.affiliation_service import (
    AFFILIATION_NOT_VERIFIED_MESSAGE,
    MAX_FAILED_ATTEMPTS,
    UNIVERSITY_NOT_FOUND_MESSAGE,
    certificate_institution_id,
    get_affiliation,
    has_verification_access,
    import_students_csv,
)
from tests.conftest import _create_user, create_student, login_as

NOT_FOUND = "University Not Found. Please select a valid approved institution."
NOT_VERIFIED = (
    "University Affiliation Not Verified. We couldn't find your student "
    "record at the selected institution. Please check your username and "
    "university name and try again."
)


# ---------- helpers ----------

def db(sql, params=()):
    connection = db_connection.get_connection()
    cursor = connection.execute(sql, params)
    connection.commit()
    rows = cursor.fetchall() if cursor.description else None
    last = cursor.lastrowid
    connection.close()
    return rows if rows is not None else last


def add_institution(name, number, status="approved"):
    return db(
        "INSERT INTO institutions (institution_name, registration_number,"
        " status) VALUES (?, ?, ?)", (name, number, status)
    )


def add_certificate(certificate_id, institution_id):
    issuer = db(
        "INSERT INTO users (institution_id, username, password_hash, role,"
        " email, email_verified) VALUES (?, ?, 'x', 'issuer', ?, 1)",
        (institution_id, f"issuer{institution_id}{certificate_id}",
         f"i{institution_id}{certificate_id}@example.com")
    )
    key = db(
        "INSERT INTO issuer_keys (issuer_id, public_key) VALUES (?, 'k')",
        (issuer,)
    )
    db(
        "INSERT INTO certificates (certificate_id, institution_id, issuer_id,"
        " key_id, encrypted_data, nonce, certificate_hash, digital_signature)"
        " VALUES (?, ?, ?, ?, x'00', x'00', 'h', x'00')",
        (certificate_id, institution_id, issuer, key)
    )


def csrf(client):
    client.get("/dashboard")
    with client.session_transaction() as sess:
        return sess["csrf_token"]


class Page:
    """Response whose .data is HTML-unescaped for readable assertions."""

    def __init__(self, response):
        self.response = response
        self.data = html.unescape(response.data.decode()).encode()


def submit_university(client, name, **extra):
    data = {"university_name": name, "csrf_token": csrf(client)}
    data.update(extra)
    return Page(client.post(
        "/verify-university", data=data, follow_redirects=True
    ))


def location(response):
    return response.headers.get("Location", "")


@pytest.fixture
def stranger(app_db, make_client):
    """Verifier with NO student record anywhere."""
    user_id = _create_user("stranger", "verifier", institution_id=1)
    client = make_client()
    login_as(client, user_id, "stranger", "verifier")
    return client, user_id


@pytest.fixture
def student_user(app_db, make_client):
    """Verifier whose verified email matches a student at university 1."""
    user_id = _create_user("alice", "verifier", institution_id=1)
    create_student(1, "S-100", "alice@example.com", "Alice")
    client = make_client()
    login_as(client, user_id, "alice", "verifier")
    return client, user_id


@pytest.fixture
def guard(monkeypatch):
    """Fails the test if protected verification logic runs."""
    calls = []

    def spy(*args, **kwargs):
        calls.append(args)
        return {"status": "Verified", "certificate": {}}

    monkeypatch.setattr(app_module, "verify_certificate", spy)
    return calls


# ---------- schema ----------

def test_student_tables_exist_and_are_empty_by_default(app_db):
    tables = {r["name"] for r in db(
        "SELECT name FROM sqlite_master WHERE type='table'")}
    assert {"students", "user_affiliations"} <= tables
    assert db("SELECT COUNT(*) AS c FROM students")[0]["c"] == 0

    columns = {r["name"] for r in db("PRAGMA table_info(students)")}
    assert "institution_id" in columns


def test_student_number_unique_only_within_university(app_db):
    other = add_institution("Other University", "REG-2")
    create_student(1, "S-1", "a@example.com")
    create_student(other, "S-1", "b@example.com")  # allowed

    with pytest.raises(Exception):
        create_student(1, "S-1", "c@example.com")


def test_same_email_may_exist_at_two_universities(app_db):
    other = add_institution("Other University", "REG-2")
    create_student(1, "S-1", "same@example.com")
    create_student(other, "S-9", "same@example.com")


# ---------- required scenarios ----------

def test_valid_university_and_valid_student(student_user):
    client, user_id = student_user

    page = submit_university(client, "Approved University").data

    assert b"University affiliation verified" in page
    affiliation = get_affiliation(user_id)
    assert affiliation["institution_id"] == 1
    assert affiliation["institution_name"] == "Approved University"


def test_university_name_is_case_insensitive(student_user):
    client, user_id = student_user

    submit_university(client, "  approved UNIVERSITY ")

    assert get_affiliation(user_id) is not None


def test_valid_university_but_student_not_found(stranger):
    client, user_id = stranger

    page = submit_university(client, "Approved University").data.decode()

    assert NOT_VERIFIED in page
    assert get_affiliation(user_id) is None
    assert not has_verification_access(user_id)


def test_invalid_university(student_user):
    client, user_id = student_user

    page = submit_university(client, "Imaginary University").data.decode()

    assert NOT_FOUND in page
    assert get_affiliation(user_id) is None


@pytest.mark.parametrize("name", ["", "   ", "%", "' OR '1'='1"])
def test_blank_or_hostile_university_name(student_user, name):
    client, user_id = student_user

    page = submit_university(client, name).data.decode()

    assert NOT_FOUND in page
    assert get_affiliation(user_id) is None


@pytest.mark.parametrize("status", ["pending", "suspended"])
def test_unapproved_university_is_not_found(student_user, status):
    client, user_id = student_user
    other = add_institution("Unapproved Institute", "REG-U", status)
    create_student(other, "U-1", "alice@example.com", "Alice")

    page = submit_university(client, "Unapproved Institute").data.decode()

    # Same message as an unknown university: existence is not revealed.
    assert NOT_FOUND in page
    assert get_affiliation(user_id) is None


def test_error_messages_match_specification():
    assert UNIVERSITY_NOT_FOUND_MESSAGE == NOT_FOUND
    assert AFFILIATION_NOT_VERIFIED_MESSAGE == NOT_VERIFIED


def test_error_pages_do_not_expose_internals(stranger):
    client, _ = stranger

    for name in ("Approved University", "Nonexistent", "'; DROP TABLE users;--"):
        page = submit_university(client, name).data.decode().lower()
        for leak in ("sqlite", "traceback", "student_id", "institution_id",
                     "select from", "insert into", "constraint", "operationalerror"):
            assert leak not in page


def test_user_cannot_use_another_universitys_records(student_user, guard):
    client, user_id = student_user
    other = add_institution("Other University", "REG-2")
    add_certificate("AB1234", 1)
    add_certificate("CD5678", other)
    submit_university(client, "Approved University")

    # Own university: allowed.
    client.post("/verify", data={"certificate_id": "AB1234"})
    assert len(guard) == 1

    # Another university: identical to an unknown certificate, logic not run.
    response = client.post("/verify", data={"certificate_id": "CD5678"})
    assert b"Not Found" in response.data
    assert b"Verified" not in response.data
    assert len(guard) == 1

    assert client.get("/qr/CD5678").status_code == 404
    assert client.get("/dynamic-qr/CD5678").status_code == 404
    assert client.get("/qr/AB1234").status_code == 200


def test_foreign_certificate_via_dynamic_token_is_blocked(
        student_user, guard, monkeypatch):
    client, _ = student_user
    other = add_institution("Other University", "REG-2")
    add_certificate("CD5678", other)
    submit_university(client, "Approved University")
    monkeypatch.setattr(app_module, "verify_dynamic_token", lambda t: "CD5678")

    response = client.get("/verify-qr/anytoken")

    assert b"Not Found" in response.data
    assert guard == []


def test_student_record_at_other_university_does_not_help(student_user):
    client, user_id = student_user
    other = add_institution("Other University", "REG-2")
    # Alice only exists at university 1; remove her there, keep one elsewhere.
    db("DELETE FROM students")
    create_student(other, "O-1", "alice@example.com", "Alice")

    page = submit_university(client, "Approved University").data.decode()

    assert NOT_VERIFIED in page
    assert get_affiliation(user_id) is None

    submit_university(client, "Other University")
    assert get_affiliation(user_id)["institution_id"] == other


def test_browser_supplied_ids_are_ignored(stranger):
    client, user_id = stranger
    other = add_institution("Other University", "REG-2")
    create_student(other, "O-1", "stranger@example.com")

    page = submit_university(
        client, "Approved University",
        institution_id=str(other), student_id="1", user_id="1",
        university_id=str(other),
    ).data.decode()

    assert NOT_VERIFIED in page
    assert get_affiliation(user_id) is None


def test_direct_access_without_university_verification(
        unaffiliated_client, guard):
    client = unaffiliated_client

    for method, url in [
        ("get", "/verify"), ("get", "/verify?certificate_id=AB1234"),
        ("post", "/verify"), ("get", "/verify-qr/token"),
        ("get", "/qr/AB1234"), ("get", "/dynamic-qr/AB1234"),
    ]:
        response = getattr(client, method)(
            url, data={"certificate_id": "AB1234"} if method == "post" else None
        )
        assert response.status_code == 302, url
        assert location(response).endswith("/dashboard"), url

    assert guard == []

    page = client.get("/dashboard").data
    assert b"University Verification" in page
    assert b"Verify Certificate</a>" not in page


def test_registering_with_a_university_is_not_verification(
        unaffiliated_client):
    """users.institution_id comes from the browser at signup; it grants nothing."""
    assert unaffiliated_client.get("/verify").status_code == 302


def test_successful_access_after_affiliation_verified(student_user, guard):
    client, _ = student_user
    assert client.get("/verify").status_code == 302

    submit_university(client, "Approved University")

    assert client.get("/verify").status_code == 200
    client.post("/verify", data={"certificate_id": "AB1234"})
    assert len(guard) == 1
    assert b"Verify Certificate</a>" in client.get("/dashboard").data


def test_administrator_is_exempt(admin_client):
    assert admin_client.get("/verify").status_code == 200

    page = admin_client.get("/dashboard").data
    assert b"University Verification" not in page
    assert b"Import Students" in page


# ---------- revocation and hardening ----------

def test_access_lost_when_student_deactivated(student_user):
    client, user_id = student_user
    submit_university(client, "Approved University")
    assert client.get("/verify").status_code == 200

    db("UPDATE students SET status = 'inactive'")

    assert client.get("/verify").status_code == 302
    assert get_affiliation(user_id) is None


def test_access_lost_when_university_suspended(student_user):
    client, _ = student_user
    submit_university(client, "Approved University")

    db("UPDATE institutions SET status = 'suspended' WHERE institution_id = 1")

    assert client.get("/verify").status_code == 302


def test_access_lost_when_account_email_changes(student_user):
    client, _ = student_user
    submit_university(client, "Approved University")

    db("UPDATE users SET email = 'someoneelse@example.com'")

    assert client.get("/verify").status_code == 302


def test_username_matching_a_student_is_not_enough(app_db, make_client):
    """Registering a username/name equal to a student must not grant access."""
    create_student(1, "S-1", "victim@example.com", "victim")
    user_id = _create_user("victim", "verifier", institution_id=1)
    db("UPDATE users SET email = 'attacker@example.com' WHERE user_id = ?",
       (user_id,))
    client = make_client()
    login_as(client, user_id, "victim", "verifier")

    page = submit_university(client, "Approved University").data.decode()

    assert NOT_VERIFIED in page


def test_unverified_email_cannot_claim_student(app_db, make_client):
    create_student(1, "S-1", "new@example.com")
    user_id = _create_user("newbie", "verifier", institution_id=1)
    db("UPDATE users SET email = 'new@example.com', email_verified = 0"
       " WHERE user_id = ?", (user_id,))
    client = make_client()
    login_as(client, user_id, "newbie", "verifier")

    assert NOT_VERIFIED in submit_university(
        client, "Approved University").data.decode()


def test_student_record_cannot_be_claimed_by_two_accounts(
        student_user, make_client):
    client, first = student_user
    submit_university(client, "Approved University")

    # A second account that somehow shares the email (e.g. after a change).
    second = _create_user("alice2", "verifier", institution_id=1)
    db("UPDATE users SET email = 'tmp@example.com' WHERE user_id = ?",
       (first,))
    db("UPDATE users SET email = 'alice@example.com' WHERE user_id = ?",
       (second,))
    other = make_client()
    login_as(other, second, "alice2", "verifier")

    assert NOT_VERIFIED in submit_university(
        other, "Approved University").data.decode()


def test_failed_attempts_are_throttled(stranger):
    client, user_id = stranger

    for _ in range(MAX_FAILED_ATTEMPTS):
        submit_university(client, "Approved University")

    # Even a correct match is refused while throttled.
    create_student(1, "S-77", "stranger@example.com")
    page = submit_university(client, "Approved University").data.decode()

    assert "Too many unsuccessful attempts" in page
    assert get_affiliation(user_id) is None


def test_attempts_are_audited(student_user):
    client, user_id = student_user
    submit_university(client, "Nope University")
    submit_university(client, "Approved University")

    actions = {r["action"] for r in db(
        "SELECT action FROM audit_logs WHERE user_id = ?", (user_id,))}

    assert "AFFILIATION_VERIFICATION_FAILED" in actions
    assert "AFFILIATION_VERIFIED" in actions


def test_verify_university_requires_login_and_csrf(
        make_client, student_user):
    guest = make_client()
    response = guest.post("/verify-university", data={"university_name": "x"})
    assert location(response).endswith("/login")

    client, user_id = student_user
    response = client.post(
        "/verify-university", data={"university_name": "Approved University"}
    )
    assert response.status_code == 400
    assert get_affiliation(user_id) is None


# ---------- admin student import ----------

CSV = (
    "student_number,full_name,email\n"
    "S-1,Alice Khan,alice@example.com\n"
    "S-2,Bob Ali,BOB@example.com\n"
    "S-3,Bad Email,not-an-email\n"
    "S-1,Duplicate Number,dup@example.com\n"
    "S-4,,missing@example.com\n"
)


def import_csv(client, institution_id, text, token=None):
    token = token or csrf_admin(client)
    return client.post("/admin/students/import", data={
        "institution_id": str(institution_id),
        "csrf_token": token,
        "students_csv": (io.BytesIO(text.encode("utf-8")), "students.csv"),
    }, content_type="multipart/form-data", follow_redirects=True)


def csrf_admin(client):
    client.get("/admin/students/import")
    with client.session_transaction() as sess:
        return sess["csrf_token"]


def test_admin_imports_students_for_one_university(admin_client):
    response = import_csv(admin_client, 1, CSV)

    assert b"Imported 2 student record(s); skipped 3." in response.data
    rows = db("SELECT institution_id, email FROM students ORDER BY student_id")
    assert [(r["institution_id"], r["email"]) for r in rows] == [
        (1, "alice@example.com"), (1, "bob@example.com")
    ]


def test_import_rejected_for_regular_user_and_guest(
        user_client, make_client):
    assert user_client.get("/admin/students/import").status_code == 403
    response = user_client.post("/admin/students/import", data={})
    assert response.status_code == 403

    guest = make_client()
    assert location(guest.get("/admin/students/import")).endswith("/login")

    assert db("SELECT COUNT(*) AS c FROM students WHERE student_number != 'S-001'")[0]["c"] == 0


def test_import_requires_csrf(admin_client):
    csrf_admin(admin_client)
    response = admin_client.post("/admin/students/import", data={
        "institution_id": "1",
        "students_csv": (io.BytesIO(CSV.encode()), "students.csv"),
    }, content_type="multipart/form-data")

    assert response.status_code == 400
    assert db("SELECT COUNT(*) AS c FROM students")[0]["c"] == 0


def test_import_rejects_unapproved_university(admin_client):
    pending = add_institution("Pending College", "REG-P", "pending")

    response = import_csv(admin_client, pending, CSV)

    assert b"valid approved institution" in response.data
    assert db("SELECT COUNT(*) AS c FROM students")[0]["c"] == 0


@pytest.mark.parametrize("text,message", [
    ("", b"empty"),
    ("a,b,c\n1,2,3\n", b"must contain the columns"),
])
def test_import_rejects_bad_files(admin_client, text, message):
    response = import_csv(admin_client, 1, text or " ")
    assert message in response.data.lower() or message in response.data


def test_import_rejects_non_utf8(admin_client):
    token = csrf_admin(admin_client)
    response = admin_client.post("/admin/students/import", data={
        "institution_id": "1", "csrf_token": token,
        "students_csv": (io.BytesIO(b"\xff\xfe\x00bad"), "students.csv"),
    }, content_type="multipart/form-data", follow_redirects=True)

    assert b"UTF-8" in response.data


def test_import_service_requires_admin(user_client):
    user_id = db("SELECT user_id FROM users WHERE username = 'regular'")[0][0]

    with pytest.raises(PermissionError):
        import_students_csv(user_id, 1, CSV)


def test_import_is_audited(admin_client):
    import_csv(admin_client, 1, CSV)

    assert db("SELECT COUNT(*) AS c FROM audit_logs"
              " WHERE action = 'STUDENTS_IMPORTED'")[0]["c"] == 1


def test_end_to_end_import_then_user_verifies(admin_client, make_client):
    import_csv(admin_client, 1, CSV)

    user_id = _create_user("alice", "verifier", institution_id=1)
    db("UPDATE users SET email = 'alice@example.com' WHERE user_id = ?",
       (user_id,))
    client = make_client()
    login_as(client, user_id, "alice", "verifier")

    assert client.get("/verify").status_code == 302
    submit_university(client, "Approved University")
    assert client.get("/verify").status_code == 200


def test_certificate_institution_lookup(app_db):
    add_certificate("AB1234", 1)

    assert certificate_institution_id("AB1234") == 1
    assert certificate_institution_id("ZZ0000") is None
    assert certificate_institution_id(None) is None
