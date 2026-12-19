import re
import time

import pytest
from cryptography.exceptions import InvalidTag

from certify.security.certificate_id import (
    generate_certificate_id,
    is_legacy_id,
    is_valid_certificate_id,
    normalize_certificate_id,
)
from certify.security.encryption import encrypt_data
from certify.security.kdf import (
    PURPOSE_CERTIFICATE_DATA,
    PURPOSE_PRIVATE_KEYS,
    decrypt_for,
    derive_key,
    encrypt_for,
)
from certify.services.email_auth_service import (
    MAX_OTP_EMAILS_PER_HOUR,
    OtpRateLimitError,
    send_user_otp,
)
from certify.services.settings_service import (
    SETTINGS,
    get_all_settings,
    get_setting,
    update_setting,
)
from tests.conftest import (
    PASSWORD,
    create_institution,
    create_user,
    db,
    full_login,
    login_as,
)

MASTER = bytes(range(32))


# ---------------------------------------------------------- HKDF

def test_subkeys_are_deterministic_distinct_and_not_the_master_key():
    a = derive_key(MASTER, PURPOSE_CERTIFICATE_DATA)
    b = derive_key(MASTER, PURPOSE_PRIVATE_KEYS)

    assert a == derive_key(MASTER, PURPOSE_CERTIFICATE_DATA)
    assert a != b
    assert MASTER not in (a, b)
    assert len(a) == len(b) == 32
    assert derive_key(bytes(32), PURPOSE_CERTIFICATE_DATA) != a


@pytest.mark.parametrize("master,purpose", [
    (b"short", PURPOSE_CERTIFICATE_DATA),
    ("x" * 32, PURPOSE_CERTIFICATE_DATA),
    (MASTER, "something-else"),
])
def test_derive_key_rejects_bad_input(master, purpose):
    with pytest.raises(ValueError):
        derive_key(master, purpose)


def test_purpose_keys_do_not_decrypt_each_other():
    encrypted, nonce = encrypt_for(MASTER, PURPOSE_PRIVATE_KEYS, b"secret")

    assert decrypt_for(MASTER, PURPOSE_PRIVATE_KEYS, encrypted, nonce) == b"secret"
    with pytest.raises(InvalidTag):
        decrypt_for(MASTER, PURPOSE_CERTIFICATE_DATA, encrypted, nonce)


def test_records_written_with_the_raw_master_key_still_decrypt():
    encrypted, nonce = encrypt_data(b"old record", MASTER)

    assert decrypt_for(
        MASTER, PURPOSE_CERTIFICATE_DATA, encrypted, nonce
    ) == b"old record"


def test_wrong_master_key_never_decrypts():
    encrypted, nonce = encrypt_for(MASTER, PURPOSE_PRIVATE_KEYS, b"x")

    with pytest.raises(InvalidTag):
        decrypt_for(bytes(32), PURPOSE_PRIVATE_KEYS, encrypted, nonce)


# ---------------------------------------------------- certificate IDs

def test_new_ids_are_long_random_and_valid():
    ids = {generate_certificate_id() for _ in range(500)}

    assert len(ids) == 500
    assert all(re.fullmatch(r"CERT(-[A-Z2-7]{5}){4}", i) for i in ids)
    assert all(is_valid_certificate_id(i) for i in ids)
    assert not any(is_legacy_id(i) for i in ids)


@pytest.mark.parametrize("value", ["ND3833", "AB0001"])
def test_legacy_ids_stay_valid(value):
    assert is_valid_certificate_id(value) and is_legacy_id(value)


@pytest.mark.parametrize("value", [
    "", "nd3833", "N3833", "ND38334", "CERT-AAAAA-BBBBB-CCCCC",
    "CERT-AAAAA-BBBBB-CCCCC-DDDD1", "CERT-AAAAA-BBBBB-CCCCC-DDDD0",
    "../etc/passwd", "AB1234\n", None, 123,
])
def test_malformed_ids_are_rejected(value):
    assert not is_valid_certificate_id(value)


def test_normalize_trims_and_uppercases_only_valid_ids():
    assert normalize_certificate_id("  nd3833 ") == "ND3833"
    assert normalize_certificate_id("cert-aaaaa-bbbbb-ccccc-ddddd") == (
        "CERT-AAAAA-BBBBB-CCCCC-DDDDD")
    assert normalize_certificate_id("nope") is None


# ------------------------------------------------------------ settings

def test_settings_default_and_validate(app_db):
    assert get_all_settings() == {k: v[0] for k, v in SETTINGS.items()}

    ceo = create_user("ceo", "boss")
    assert update_setting(ceo, "login_max_failures", "7") == 7
    assert get_setting("login_max_failures") == 7

    for bad in ("0", "999", "abc", ""):
        with pytest.raises(ValueError):
            update_setting(ceo, "login_max_failures", bad)

    with pytest.raises(ValueError):
        update_setting(ceo, "no_such_setting", "1")

    assert db("SELECT COUNT(*) AS c FROM audit_logs WHERE action = 'SETTING_CHANGED'")[0]["c"] == 1


def test_only_the_ceo_can_change_settings(app_db, university):
    admin = create_user("university_admin", "registrar", university)
    student = create_user("student", "scholar", university)

    for user_id in (admin, student, 9999):
        with pytest.raises(PermissionError):
            update_setting(user_id, "session_idle_minutes", "10")

    assert get_setting("session_idle_minutes") == 30


def test_settings_fall_back_to_defaults_without_a_database(tmp_path, monkeypatch):
    import certify.database.connection as c
    monkeypatch.setattr(c, "DATABASE_PATH", tmp_path / "missing" / "x.db")
    monkeypatch.setattr("certify.config.create_storage_directories", lambda: None)

    assert get_setting("login_max_failures") == 5


# ------------------------------------------------------- login throttle

def attempt(client, username, password="wrong-password"):
    return client.post("/login", data={"username": username, "password": password})


def test_login_locks_out_after_repeated_failures(make_client, university, outbox):
    create_user("student", "victim", university)
    client = make_client()

    for _ in range(5):
        assert attempt(client, "victim").status_code == 200

    response = attempt(client, "victim", PASSWORD)     # even the right password
    assert response.status_code == 429
    assert b"Too many sign-in attempts" in response.data
    assert outbox.count("login") == 0                   # and no email is sent


def test_lockout_is_per_account_and_does_not_reveal_existence(
        make_client, university, outbox):
    create_user("student", "victim", university)
    create_user("student", "bystander", university)
    client = make_client()

    for _ in range(5):
        attempt(client, "victim")
        attempt(client, "ghost-account")

    assert attempt(client, "ghost-account").status_code == 429
    assert attempt(client, "victim").status_code == 429
    # A different real account is unaffected.
    other = make_client()
    other_response = other.post("/login", data={"username": "bystander", "password": PASSWORD})
    assert other_response.status_code == 302


def test_successful_login_resets_the_failure_counter(make_client, university, outbox):
    create_user("student", "victim", university)
    client = make_client()

    for _ in range(4):
        attempt(client, "victim")

    assert attempt(client, "victim", PASSWORD).status_code == 302

    fresh = make_client()
    for _ in range(4):
        assert attempt(fresh, "victim").status_code == 200


def test_ip_wide_limit_stops_password_spraying(make_client, university):
    client = make_client()

    for i in range(20):
        attempt(client, f"user{i}")

    assert attempt(client, "yet-another-name").status_code == 429


def test_lockout_threshold_is_a_ceo_setting(make_client, university):
    ceo = create_user("ceo", "boss")
    update_setting(ceo, "login_max_failures", "3")
    create_user("student", "victim", university)
    client = make_client()

    for _ in range(3):
        attempt(client, "victim")

    assert attempt(client, "victim", PASSWORD).status_code == 429


# --------------------------------------------------------- email flood

def test_verification_emails_per_account_are_capped(app_db, university, outbox):
    user_id = create_user("student", "scholar", university)

    for _ in range(MAX_OTP_EMAILS_PER_HOUR):
        send_user_otp(user_id, "login")

    with pytest.raises(OtpRateLimitError):
        send_user_otp(user_id, "login")

    assert outbox.count("login") == MAX_OTP_EMAILS_PER_HOUR


def test_recovery_endpoint_is_rate_limited_per_ip(make_client, university, outbox):
    create_user("student", "pending", university, email_verified=0,
                email="pending@example.com")
    client = make_client()
    body = {"username": "pending", "email": "pending@example.com"}

    for _ in range(10):
        client.post("/recover-registration", data=body)

    sent = outbox.count("registration")
    client.post("/recover-registration", data=body)

    assert outbox.count("registration") == sent        # 11th request: nothing sent


# ----------------------------------------------------------------- CSRF

def test_post_without_token_is_rejected_everywhere(make_client, university):
    client = make_client()

    for url in ("/login", "/logout", "/verify-login", "/resend-login-otp",
                "/recover-registration", "/verify-registration"):
        response = client.post(url, data={"username": "x"}, skip_csrf=True)
        assert response.status_code == 400, url


def test_post_with_wrong_token_is_rejected(make_client, university):
    client = make_client()
    client.get("/login")

    response = client.post("/login", data={
        "username": "x", "password": "y", "csrf_token": "forged"
    })

    assert response.status_code == 400


def test_forms_carry_a_token_that_works(make_client, university, outbox):
    create_user("student", "scholar", university)
    client = make_client()

    page = client.get("/login").data.decode()
    token = re.search(r'name="csrf_token" value="([0-9a-f]{64})"', page).group(1)

    response = client.post("/login", data={
        "username": "scholar", "password": PASSWORD, "csrf_token": token
    }, skip_csrf=True)

    assert response.status_code == 302


def test_csrf_token_is_per_session(make_client):
    a, b = make_client(), make_client()
    token_a = re.search(r'value="([0-9a-f]{64})"', a.get("/login").data.decode()).group(1)

    response = b.post("/login", data={"username": "x", "password": "y",
                                      "csrf_token": token_a}, skip_csrf=True)
    assert response.status_code == 400


# ------------------------------------------------- roles from database

def test_session_cannot_carry_a_role(make_client, university):
    user_id = create_user("student", "scholar", university)
    client = make_client()
    login_as(client, user_id)

    with client.session_transaction() as sess:
        sess["role"] = "ceo"
        sess["is_admin"] = True

    assert client.get("/ceo").status_code == 403
    assert client.get("/dashboard").headers["Location"].endswith("/student")


def test_role_change_in_database_applies_immediately(make_client, university):
    user_id = create_user("university_admin", "registrar", university)
    client = make_client()
    login_as(client, user_id)
    assert client.get("/university").status_code == 200

    db("UPDATE users SET role = 'student' WHERE user_id = ?", (user_id,))

    assert client.get("/university").status_code == 403
    assert client.get("/student").status_code == 200


def test_deactivated_user_is_signed_out_on_next_request(make_client, university):
    user_id = create_user("student", "scholar", university)
    client = make_client()
    login_as(client, user_id)
    assert client.get("/student").status_code == 200

    db("UPDATE users SET is_active = 0 WHERE user_id = ?", (user_id,))

    assert client.get("/student").headers["Location"].endswith("/login")
    with client.session_transaction() as sess:
        assert "user_id" not in sess


def test_removed_user_cannot_use_an_old_session(make_client, university):
    user_id = create_user("student", "scholar", university)
    client = make_client()
    login_as(client, user_id)

    db("UPDATE users SET removed_at = CURRENT_TIMESTAMP WHERE user_id = ?", (user_id,))

    assert client.get("/student").status_code == 302


def test_each_role_sees_only_its_own_dashboard(make_client, university):
    people = {
        "ceo": create_user("ceo", "boss"),
        "university_admin": create_user("university_admin", "registrar", university),
        "student": create_user("student", "scholar", university),
    }
    pages = {"ceo": "/ceo", "university_admin": "/university", "student": "/student"}

    for role, user_id in people.items():
        client = make_client()
        login_as(client, user_id)
        assert client.get("/dashboard").headers["Location"].endswith(pages[role])

        for other_role, url in pages.items():
            expected = 200 if other_role == role else 403
            assert client.get(url).status_code == expected, (role, url)


def test_suspended_university_admin_is_blocked(make_client, university):
    user_id = create_user("university_admin", "registrar", university)
    client = make_client()
    login_as(client, user_id)
    assert client.get("/university").status_code == 200

    db("UPDATE institutions SET status = 'suspended'")

    assert client.get("/university").status_code == 403


def test_guest_is_redirected_from_role_pages(make_client):
    client = make_client()

    for url in ("/dashboard", "/ceo", "/university", "/student"):
        response = client.get(url)
        assert response.status_code == 302 and response.headers["Location"].endswith("/login")


def test_login_requires_approved_university_for_admins(make_client, outbox):
    pending = create_institution("Pending U", "P-1", "pending")
    create_user("university_admin", "early_bird", pending)

    response = make_client().post("/login", data={
        "username": "early_bird", "password": PASSWORD})

    assert b"Invalid credentials" in response.data
    assert outbox.count("login") == 0


def test_ceo_can_sign_in_without_a_university(make_client, outbox):
    create_user("ceo", "boss")
    client = make_client()

    response = full_login(client, "boss", outbox)

    assert response.headers["Location"].endswith("/dashboard")
    assert client.get("/dashboard").headers["Location"].endswith("/ceo")


# --------------------------------------------------- session and cookies

def test_idle_session_expires(make_client, university):
    user_id = create_user("student", "scholar", university)
    client = make_client()
    login_as(client, user_id)
    assert client.get("/student").status_code == 200

    with client.session_transaction() as sess:
        sess["last_seen"] = int(time.time()) - 31 * 60

    response = client.get("/student")
    assert response.headers["Location"].endswith("/login")
    with client.session_transaction() as sess:
        assert "user_id" not in sess


def test_session_inside_the_idle_window_survives(make_client, university):
    user_id = create_user("student", "scholar", university)
    client = make_client()
    login_as(client, user_id)

    with client.session_transaction() as sess:
        sess["last_seen"] = int(time.time()) - 25 * 60

    assert client.get("/student").status_code == 200


def test_idle_timeout_is_a_ceo_setting(make_client, university):
    ceo = create_user("ceo", "boss")
    update_setting(ceo, "session_idle_minutes", "5")
    user_id = create_user("student", "scholar", university)
    client = make_client()
    login_as(client, user_id)

    with client.session_transaction() as sess:
        sess["last_seen"] = int(time.time()) - 6 * 60

    assert client.get("/student").status_code == 302


def test_session_has_an_absolute_lifetime(make_client, university):
    user_id = create_user("student", "scholar", university)
    client = make_client()
    login_as(client, user_id)

    with client.session_transaction() as sess:
        sess["auth_started_at"] = int(time.time()) - 9 * 3600
        sess["last_seen"] = int(time.time())

    assert client.get("/student").status_code == 302


def test_session_cookie_flags(make_client, university):
    response = make_client().get("/login")
    cookie = response.headers.get("Set-Cookie", "")

    assert "certify_session=" in cookie
    assert "HttpOnly" in cookie
    assert "SameSite=Lax" in cookie
    assert "Secure" not in cookie                      # plain-http development


def test_session_cookie_is_secure_over_https(make_client, monkeypatch):
    monkeypatch.setenv("CERTIFY_PUBLIC_URL", "https://certify.example.edu")

    assert "Secure" in make_client().get("/login").headers["Set-Cookie"]


def test_security_headers_and_csp_nonce(make_client):
    response = make_client().get("/verify")

    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["X-Frame-Options"] == "DENY"
    csp = response.headers["Content-Security-Policy"]
    assert "default-src 'self'" in csp and "frame-ancestors 'none'" in csp
    assert "'unsafe-inline'" not in csp.split("script-src")[1].split(";")[0]


def test_authenticated_pages_are_not_cached(make_client, university):
    user_id = create_user("student", "scholar", university)
    client = make_client()
    login_as(client, user_id)

    assert client.get("/student").headers["Cache-Control"] == "no-store"


def test_error_pages_do_not_leak_details(make_client):
    response = make_client().get("/definitely-not-a-page")

    assert response.status_code == 404
    assert b"Traceback" not in response.data and b"werkzeug" not in response.data.lower()
