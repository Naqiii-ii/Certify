import re
from collections import Counter

import pytest

import certify.database.connection as db_connection
import certify.server.app as app_module
from certify.server.app import create_app
from tests.conftest import login_as

PASSWORD = "StrongPassword123"


class Outbox:
    def __init__(self):
        self.messages = []

    def send(self, recipient, otp, purpose="login"):
        self.messages.append(
            {"recipient": recipient, "otp": otp, "purpose": purpose}
        )

    def last(self, purpose):
        for message in reversed(self.messages):
            if message["purpose"] == purpose:
                return message["otp"]
        return None


@pytest.fixture
def outbox(monkeypatch):
    box = Outbox()
    monkeypatch.setattr(
        "certify.services.email_auth_service.send_otp_email", box.send
    )
    return box


def register(client, username="alice", email="alice@example.com", **extra):
    data = {
        "username": username,
        "email": email,
        "password": PASSWORD,
        "institution_id": "1",
    }
    data.update(extra)
    return client.post("/register", data=data)


def location(response):
    return response.headers.get("Location", "")


def csrf_for(client):
    client.get("/admin/universities/new")
    with client.session_transaction() as sess:
        return sess["csrf_token"]


def institution_count():
    connection = db_connection.get_connection()
    count = connection.execute(
        "SELECT COUNT(*) AS c FROM institutions"
    ).fetchone()["c"]
    connection.close()
    return count


# ---------- homepage ----------

def test_homepage_shows_only_register_and_login(make_client):
    response = make_client().get("/")
    html = response.data.decode()

    assert response.status_code == 200
    assert "CERTIFY" in html
    assert "A secure platform for digital certificate issuance" in html

    links = re.findall(r'<a [^>]*href="([^"]+)"[^>]*>(.*?)</a>', html, re.S)
    assert sorted((href, text.strip()) for href, text in links) == [
        ("/login", "Login"),
        ("/register", "Register"),
    ]
    assert "Verify Certificate" not in html
    assert "Application Successfully Running" not in html


def test_register_page_opens(make_client):
    response = make_client().get("/register")

    assert response.status_code == 200
    assert b"Approved University" in response.data


def test_register_page_offers_no_new_university_fields(make_client):
    html = make_client().get("/register").data.decode()

    assert "new_institution_name" not in html
    assert "new_registration_number" not in html


# ---------- registration flow ----------

def test_registration_flow_requires_manual_login(make_client, outbox):
    client = make_client()

    response = register(client)
    assert location(response).endswith("/verify-registration")
    assert outbox.last("registration")

    # Not logged in after registering.
    with client.session_transaction() as sess:
        assert "user_id" not in sess
    assert location(client.get("/dashboard")).endswith("/login")

    # Verify the email: success message and redirect to login.
    response = client.post(
        "/verify-registration", data={"otp": outbox.last("registration")}
    )
    assert location(response).endswith("/login")

    page = client.get("/login")
    assert b"Email verified" in page.data

    # Still not logged in after email verification.
    with client.session_transaction() as sess:
        assert "user_id" not in sess
    assert location(client.get("/dashboard")).endswith("/login")

    # Manual password login sends a separate login OTP.
    assert outbox.last("login") is None
    response = client.post(
        "/login", data={"username": "alice", "password": PASSWORD}
    )
    assert location(response).endswith("/verify-login")
    assert outbox.last("login")

    # Password alone does not grant dashboard access.
    assert location(client.get("/dashboard")).endswith("/login")

    # Login OTP grants access.
    response = client.post(
        "/verify-login", data={"otp": outbox.last("login")}
    )
    assert location(response).endswith("/dashboard")
    assert client.get("/dashboard").status_code == 200


def test_registration_otp_cannot_be_used_as_login_otp(make_client, outbox):
    client = make_client()
    register(client)
    registration_code = outbox.last("registration")
    client.post("/verify-registration", data={"otp": registration_code})

    client.post("/login", data={"username": "alice", "password": PASSWORD})
    login_code = outbox.last("login")

    if registration_code != login_code:
        response = client.post(
            "/verify-login", data={"otp": registration_code}
        )
        assert b"Invalid or expired login code" in response.data

    assert location(client.get("/dashboard")).endswith("/login")


def test_unverified_user_cannot_login(make_client, outbox):
    client = make_client()
    register(client)

    response = client.post(
        "/login", data={"username": "alice", "password": PASSWORD}
    )

    assert b"Invalid credentials" in response.data
    assert outbox.last("login") is None


def test_registration_ignores_new_university_fields(make_client, outbox):
    client = make_client()
    before = institution_count()

    response = client.post("/register", data={
        "username": "mallory",
        "email": "mallory@example.com",
        "password": PASSWORD,
        "institution_id": "",
        "new_institution_name": "Sneaky College",
        "new_registration_number": "SNEAK-1",
    })

    assert b"approved university" in response.data
    assert institution_count() == before

    response = client.post("/register", data={
        "username": "mallory",
        "email": "mallory@example.com",
        "password": PASSWORD,
        "institution_id": "1",
        "new_institution_name": "Sneaky College",
        "new_registration_number": "SNEAK-1",
    })

    assert location(response).endswith("/verify-registration")
    assert institution_count() == before


def test_registration_rejects_unapproved_institution(make_client, outbox):
    connection = db_connection.get_connection()
    connection.execute(
        "INSERT INTO institutions (institution_name, registration_number, status)"
        " VALUES ('Pending College', 'REG-P', 'pending')"
    )
    connection.commit()
    connection.close()

    response = register(make_client(), institution_id="2")

    assert b"approved institution" in response.data


# ---------- certificate verification access ----------

GUEST_URLS = [
    ("get", "/verify"),
    ("get", "/verify?certificate_id=ND3833"),
    ("post", "/verify"),
    ("get", "/verify-qr/sometoken"),
    ("get", "/qr/ND3833"),
    ("get", "/dynamic-qr/ND3833"),
]


@pytest.mark.parametrize("method,url", GUEST_URLS)
def test_guest_is_redirected_to_login(make_client, monkeypatch, method, url):
    def must_not_run(*args, **kwargs):
        raise AssertionError("Protected logic executed for a guest.")

    monkeypatch.setattr(app_module, "verify_certificate", must_not_run)
    monkeypatch.setattr(app_module, "verify_dynamic_token", must_not_run)
    monkeypatch.setattr(app_module, "generate_certificate_qr", must_not_run)
    monkeypatch.setattr(app_module, "generate_dynamic_qr_image", must_not_run)

    client = make_client()
    response = getattr(client, method)(
        url, data={"certificate_id": "ND3833"} if method == "post" else None
    )

    assert response.status_code == 302
    assert location(response).endswith("/login")
    assert b"Verified" not in response.data


def test_authenticated_users_can_open_verification(user_client, admin_client):
    for client in (user_client, admin_client):
        response = client.get("/verify")
        assert response.status_code == 200
        assert b"Verify a Certificate" in response.data


def test_inactive_user_loses_verification_access(user_client):
    connection = db_connection.get_connection()
    connection.execute("UPDATE users SET is_active = 0")
    connection.commit()
    connection.close()

    response = user_client.get("/verify")

    assert response.status_code == 302
    assert location(response).endswith("/login")
    with user_client.session_transaction() as sess:
        assert "user_id" not in sess


def test_guest_returns_to_verification_after_login(make_client, outbox):
    client = make_client()
    register(client)
    client.post(
        "/verify-registration", data={"otp": outbox.last("registration")}
    )
    client.get("/logout")

    assert location(client.get("/verify")).endswith("/login")

    client.post("/login", data={"username": "alice", "password": PASSWORD})
    response = client.post(
        "/verify-login", data={"otp": outbox.last("login")}
    )

    assert location(response).endswith("/verify")


@pytest.mark.parametrize("target", [
    "https://evil.example/", "//evil.example/", "javascript:alert(1)",
])
def test_unsafe_next_url_is_ignored(make_client, outbox, target):
    client = make_client()
    register(client)
    client.post(
        "/verify-registration", data={"otp": outbox.last("registration")}
    )

    with client.session_transaction() as sess:
        sess["next_url"] = target

    client.post("/login", data={"username": "alice", "password": PASSWORD})
    response = client.post(
        "/verify-login", data={"otp": outbox.last("login")}
    )

    assert location(response).endswith("/dashboard")


# ---------- admin-only university creation ----------

def test_guest_is_redirected_from_admin_route(make_client):
    client = make_client()

    for method in (client.get, client.post):
        response = method("/admin/universities/new")
        assert response.status_code == 302
        assert location(response).endswith("/login")


def test_regular_user_gets_403_on_admin_route(user_client):
    before = institution_count()

    assert user_client.get("/admin/universities/new").status_code == 403

    response = user_client.post("/admin/universities/new", data={
        "institution_name": "Hacked University",
        "registration_number": "HACK-1",
        "csrf_token": "anything",
    })

    assert response.status_code == 403
    assert institution_count() == before


def test_issuer_also_gets_403(app_db, make_client):
    connection = db_connection.get_connection()
    cursor = connection.execute(
        "INSERT INTO users (institution_id, username, password_hash, role,"
        " email, email_verified) VALUES (1, 'iss', 'x', 'issuer',"
        " 'iss@example.com', 1)"
    )
    connection.commit()
    user_id = cursor.lastrowid
    connection.close()

    client = make_client()
    login_as(client, user_id, "iss", "issuer")

    assert client.get("/admin/universities/new").status_code == 403


def test_session_role_cannot_be_forged(user_client):
    """A tampered session role must not grant admin access."""
    with user_client.session_transaction() as sess:
        sess["role"] = "admin"

    assert user_client.get("/admin/universities/new").status_code == 403


def test_demoted_admin_loses_access(admin_client):
    assert admin_client.get("/admin/universities/new").status_code == 200

    connection = db_connection.get_connection()
    connection.execute("UPDATE users SET role = 'verifier'")
    connection.commit()
    connection.close()

    assert admin_client.get("/admin/universities/new").status_code == 403


def test_admin_can_create_university(admin_client, make_client):
    token = csrf_for(admin_client)
    before = institution_count()

    response = admin_client.post("/admin/universities/new", data={
        "institution_name": "  Brand New University ",
        "registration_number": "BNU-100",
        "csrf_token": token,
    })

    assert response.status_code == 302
    assert institution_count() == before + 1

    connection = db_connection.get_connection()
    row = connection.execute(
        "SELECT institution_name, status FROM institutions"
        " WHERE registration_number = 'BNU-100'"
    ).fetchone()
    audit = connection.execute(
        "SELECT COUNT(*) AS c FROM audit_logs"
        " WHERE action = 'INSTITUTION_CREATED'"
    ).fetchone()["c"]
    connection.close()

    assert row["institution_name"] == "Brand New University"
    assert row["status"] == "approved"
    assert audit == 1

    # Immediately available to everyone registering.
    assert b"Brand New University" in make_client().get("/register").data


def test_admin_create_requires_csrf_token(admin_client):
    csrf_for(admin_client)
    before = institution_count()

    response = admin_client.post("/admin/universities/new", data={
        "institution_name": "No Token University",
        "registration_number": "NT-1",
    })

    assert response.status_code == 400
    assert institution_count() == before


def test_admin_duplicate_registration_number_rejected(admin_client):
    token = csrf_for(admin_client)

    response = admin_client.post("/admin/universities/new", data={
        "institution_name": "Copycat",
        "registration_number": "REG-001",
        "csrf_token": token,
    }, follow_redirects=True)

    assert b"already exists" in response.data


@pytest.mark.parametrize("name,number", [("", "X-1"), ("Some Uni", ""), ("  ", "  ")])
def test_admin_create_validates_input(admin_client, name, number):
    token = csrf_for(admin_client)
    before = institution_count()

    admin_client.post("/admin/universities/new", data={
        "institution_name": name,
        "registration_number": number,
        "csrf_token": token,
    })

    assert institution_count() == before


def test_dashboard_shows_create_university_only_to_admins(
        admin_client, user_client):
    assert b"Create University" in admin_client.get("/dashboard").data

    page = user_client.get("/dashboard").data
    assert b"Create University" not in page
    assert b"/admin/" not in page
    assert b"Verify Certificate" in page


# ---------- route registration ----------

def test_expected_routes_registered_once():
    rules = create_app().url_map.iter_rules()
    seen = Counter(
        (rule.rule, method)
        for rule in rules
        for method in rule.methods
        if method not in ("HEAD", "OPTIONS")
    )

    assert not [key for key, count in seen.items() if count > 1]

    paths = {path for path, _ in seen}
    for path in ("/", "/register", "/login", "/verify-login",
                 "/verify-registration", "/verify", "/dashboard",
                 "/admin/universities/new"):
        assert path in paths
