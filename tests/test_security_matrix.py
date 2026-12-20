"""Security checks generated from the live URL map (new routes are covered
automatically)."""

import re

import pytest

from tests.conftest import create_user, login_as, create_student_record

PREFIX_ROLE = {"/ceo": "ceo", "/university": "university_admin",
               "/student": "student"}
# Public POSTs that legitimately accept anonymous users (still CSRF-checked).
PUBLIC_POSTS = {"/login", "/verify-login", "/resend-login-otp",
                "/verify-registration", "/resend-registration-otp",
                "/recover-registration", "/register/university",
                "/register/student", "/verify", "/logout"}


def routes(app, method):
    for rule in app.url_map.iter_rules():
        if method in rule.methods and rule.endpoint != "static":
            yield rule


def fill(rule):
    path = rule.rule
    for arg in rule.arguments:
        path = re.sub(rf"<(?:[a-z]+:)?{arg}>", "1", path)
    return path


def role_of(path):
    for prefix, role in PREFIX_ROLE.items():
        if path.startswith(prefix):
            return role
    return None


@pytest.fixture
def actors(app_db, university, make_client):
    other = {}
    users = {
        "ceo": create_user("ceo", "m_ceo"),
        "university_admin": create_user("university_admin", "m_adm", university),
        "student": create_user("student", "m_stu", university),
    }
    create_student_record(university, "M-1", "Matrix", "m@x.edu",
                          user_id=users["student"])
    for role, uid in users.items():
        c = make_client()
        login_as(c, uid)
        other[role] = c
    other["anon"] = make_client()
    return other


def test_staff_and_student_areas_require_login(actors):
    app = actors["anon"].application
    checked = 0
    for rule in routes(app, "GET"):
        if role_of(rule.rule):
            r = actors["anon"].get(fill(rule))
            assert r.status_code == 302 and "/login" in r.headers["Location"], rule.rule
            checked += 1
    assert checked >= 20


def test_every_get_area_rejects_wrong_roles(actors):
    app = actors["anon"].application
    for rule in routes(app, "GET"):
        required = role_of(rule.rule)
        if not required:
            continue
        for role in ("ceo", "university_admin", "student"):
            if role == required:
                continue
            code = actors[role].get(fill(rule)).status_code
            assert code == 403, f"{role} -> {rule.rule}: {code}"


def test_every_post_area_rejects_wrong_roles(actors):
    app = actors["anon"].application
    for rule in routes(app, "POST"):
        required = role_of(rule.rule)
        if not required or rule.rule == "/logout":
            continue
        for role in ("ceo", "university_admin", "student"):
            if role == required:
                continue
            code = actors[role].post(fill(rule), data={}).status_code
            assert code == 403, f"{role} POST {rule.rule}: {code}"


def test_every_post_requires_csrf_token(actors):
    app = actors["anon"].application
    checked = 0
    for rule in routes(app, "POST"):
        role = role_of(rule.rule) or "anon"
        client = actors[role]
        r = client.post(fill(rule), data={}, skip_csrf=True)
        assert r.status_code == 400, f"{rule.rule}: {r.status_code}"
        checked += 1
    assert checked >= 25


def test_unlisted_public_posts_are_the_expected_ones(actors):
    app = actors["anon"].application
    public = {rule.rule for rule in routes(app, "POST")
              if not role_of(rule.rule)}
    assert public <= PUBLIC_POSTS, public - PUBLIC_POSTS


def test_no_page_leaks_secrets(actors):
    app = actors["anon"].application
    markers = ("PRIVATE KEY", "password_hash", "pbkdf2:", "scrypt:",
               "otp_secret", "master.key")
    for role, client in actors.items():
        for rule in routes(app, "GET"):
            if rule.arguments:
                continue
            body = client.get(rule.rule).data.decode("utf-8", "ignore")
            for marker in markers:
                assert marker not in body, f"{role} {rule.rule} leaks {marker}"


def test_storage_is_not_web_accessible(actors):
    c = actors["anon"]
    for path in ("/storage/master.key", "/static/../storage/master.key",
                 "/storage/keys/issuer_1.enc", "/storage/certify.db",
                 "/.env", "/certify.db"):
        assert c.get(path).status_code in (404, 400)


@pytest.mark.parametrize("payload", [
    "' OR '1'='1", "admin'--", "x'; DROP TABLE users;--", "\" OR \"\"=\""])
def test_sql_injection_in_login_and_lookups(actors, payload):
    c = actors["anon"]
    r = c.post("/login", data={"username": payload, "password": payload})
    assert r.status_code in (200, 302, 429)
    assert not r.headers.get("Location", "").endswith("/verify-login")
    c.get("/verify", query_string={"certificate_id": payload})
    c.post("/recover-registration", data={"username": payload,
                                          "email": payload})
    # the users table is intact
    from tests.test_university_applications import query
    assert query("SELECT COUNT(*) AS n FROM users")[0]["n"] == 3


def test_session_forgery_does_not_grant_roles(actors, make_client):
    c = make_client()
    with c.session_transaction() as s:
        s["role"] = "ceo"
        s["user_id"] = 999999
    assert c.get("/ceo").status_code == 302
    student = actors["student"]
    with student.session_transaction() as s:
        s["role"] = "ceo"
    assert student.get("/ceo").status_code == 403


def test_error_pages_do_not_expose_internals(actors):
    r = actors["anon"].get("/definitely-missing")
    assert r.status_code == 404
    for leak in (b"Traceback", b"sqlite3", b"/home/"):
        assert leak not in r.data
