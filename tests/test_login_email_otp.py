import re
import time

import pytest

import certify.database.connection as db_connection
from certify.database.schema import create_tables
from certify.server.app import create_app
from certify.services.email_otp_service import (
    MAX_ATTEMPTS,
    create_email_otp,
    verify_email_otp,
)
from certify.services.login_auth_service import (
    authenticate_password,
    complete_login,
)
from certify.services.registration_auth_service import (
    register_user_with_email,
)

PASSWORD = "StrongPassword123"


class Outbox:
    """Captures OTP emails instead of sending them through SMTP."""

    def __init__(self):
        self.messages = []
        self.fail = False

    def send(self, recipient, otp, purpose="login"):
        if self.fail:
            raise RuntimeError("SMTP down")
        self.messages.append(
            {"recipient": recipient, "otp": otp, "purpose": purpose}
        )

    def last(self, purpose=None):
        for message in reversed(self.messages):
            if purpose is None or message["purpose"] == purpose:
                return message["otp"]
        return None

    def count(self, purpose=None):
        return len([
            m for m in self.messages
            if purpose is None or m["purpose"] == purpose
        ])


@pytest.fixture
def outbox(monkeypatch):
    box = Outbox()
    monkeypatch.setattr(
        "certify.services.email_auth_service.send_otp_email", box.send
    )
    return box


@pytest.fixture
def env(tmp_path, monkeypatch, outbox):
    monkeypatch.setattr(
        db_connection, "DATABASE_PATH", tmp_path / "login_otp_test.db"
    )
    monkeypatch.setenv("CERTIFY_OTP_SECRET", "test-otp-secret")
    monkeypatch.setenv("CERTIFY_SECRET_KEY", "test-session-secret")
    create_tables()

    connection = db_connection.get_connection()
    connection.execute(
        "INSERT INTO institutions (institution_name, registration_number, status)"
        " VALUES ('Approved University', 'REG-001', 'approved')"
    )
    connection.commit()
    connection.close()

    return tmp_path


@pytest.fixture
def client(env):
    app = create_app()
    app.config["TESTING"] = True
    return app.test_client()


def make_user(outbox, username="alice", email="alice@example.com",
              pending_institution=False, verified=True):
    if pending_institution:
        result = register_user_with_email(
            username, email, PASSWORD,
            new_institution_name=f"New College {username}",
            new_registration_number=f"NEW-{username}"
        )
        assert result["institution_status"] == "pending"
    else:
        result = register_user_with_email(
            username, email, PASSWORD, institution_id=1
        )

    if verified:
        assert verify_email_otp(
            result["challenge_id"], outbox.last("registration")
        )

    return result["user_id"]


def password_login(client, username="alice", password=PASSWORD):
    return client.post(
        "/login", data={"username": username, "password": password}
    )


def submit_otp(client, otp):
    return client.post("/verify-login", data={"otp": otp})


def allow_resend(client):
    with client.session_transaction() as sess:
        sess["login_otp_sent_at"] = 0


def wrong_code(real):
    return "000000" if real != "000000" else "111111"


# ---------- service level ----------

def test_authenticate_password_accepts_eligible_user(env, outbox):
    make_user(outbox)
    user = authenticate_password("alice", PASSWORD)

    assert user["username"] == "alice"
    assert user["role"] == "verifier"


@pytest.mark.parametrize("username,password", [
    ("alice", "WrongPassword"),
    ("nobody", PASSWORD),
    ("", ""),
])
def test_authenticate_password_rejects_bad_credentials(
        env, outbox, username, password):
    make_user(outbox)
    assert authenticate_password(username, password) is None


def test_authenticate_password_rejects_non_string(env):
    assert authenticate_password(None, PASSWORD) is None
    assert authenticate_password("alice", None) is None


def test_authenticate_password_rejects_unverified_email(env, outbox):
    make_user(outbox, verified=False)
    assert authenticate_password("alice", PASSWORD) is None


def test_authenticate_password_rejects_inactive_user(env, outbox):
    user_id = make_user(outbox)
    connection = db_connection.get_connection()
    connection.execute(
        "UPDATE users SET is_active = 0 WHERE user_id = ?", (user_id,)
    )
    connection.commit()
    connection.close()

    assert authenticate_password("alice", PASSWORD) is None


def test_authenticate_password_rejects_pending_institution(env, outbox):
    make_user(outbox, pending_institution=True)
    assert authenticate_password("alice", PASSWORD) is None


def test_admin_without_institution_can_authenticate(env, outbox):
    user_id = make_user(outbox)
    connection = db_connection.get_connection()
    connection.execute(
        "UPDATE users SET role = 'admin', institution_id = NULL"
        " WHERE user_id = ?", (user_id,)
    )
    connection.commit()
    connection.close()

    assert authenticate_password("alice", PASSWORD)["role"] == "admin"


def test_login_otp_is_stored_hashed(env, outbox):
    user_id = make_user(outbox)
    challenge = create_email_otp(user_id, "login")

    connection = db_connection.get_connection()
    row = connection.execute(
        "SELECT otp_hash FROM email_otps WHERE challenge_id = ?",
        (challenge["challenge_id"],)
    ).fetchone()
    connection.close()

    assert row["otp_hash"] != challenge["otp"]
    assert len(row["otp_hash"]) == 64


def test_registration_otp_cannot_complete_login(env, outbox):
    user_id = make_user(outbox, verified=False)
    challenge = create_email_otp(user_id, "registration")

    assert complete_login(
        user_id, challenge["challenge_id"], challenge["otp"]
    ) is None


def test_login_otp_bound_to_its_user(env, outbox):
    alice = make_user(outbox)
    bob = make_user(outbox, "bob", "bob@example.com")
    challenge = create_email_otp(alice, "login")

    assert complete_login(
        bob, challenge["challenge_id"], challenge["otp"]
    ) is None
    # Alice's own code is still usable: the mismatch used no attempt.
    assert complete_login(
        alice, challenge["challenge_id"], challenge["otp"]
    )["username"] == "alice"


# ---------- end to end ----------

def test_full_flow_register_verify_login_logout(client, outbox):
    # Registration through the web routes.
    response = client.post("/register", data={
        "username": "alice",
        "email": "alice@example.com",
        "password": PASSWORD,
        "institution_id": "1",
    })
    assert response.status_code == 302
    assert "/verify-registration" in response.headers["Location"]
    assert outbox.count("registration") == 1

    # Login is refused until the email is verified.
    client.get("/logout")
    response = password_login(client)
    assert b"Invalid credentials" in response.data
    assert outbox.count("login") == 0

    # Verify email.
    response = client.post(
        "/verify-registration", data={"otp": outbox.last("registration")}
    )
    assert response.status_code == 302
    assert response.headers["Location"].endswith("/login")

    # Step 1: password.
    response = password_login(client)
    assert response.status_code == 302
    assert response.headers["Location"].endswith("/verify-login")
    assert outbox.count("login") == 1
    assert outbox.messages[-1]["recipient"] == "alice@example.com"

    # Not logged in yet.
    response = client.get("/dashboard")
    assert response.status_code == 302
    assert response.headers["Location"].endswith("/login")

    # Step 2: email OTP.
    response = submit_otp(client, outbox.last("login"))
    assert response.status_code == 302
    assert response.headers["Location"].endswith("/dashboard")

    response = client.get("/dashboard")
    assert response.status_code == 200
    assert b"alice" in response.data

    # Logout ends the session.
    response = client.post("/logout")
    assert response.status_code == 302
    response = client.get("/dashboard")
    assert response.headers["Location"].endswith("/login")


def test_wrong_password_sends_no_email(client, outbox):
    make_user(outbox)
    response = password_login(client, password="Nope12345")

    assert b"Invalid credentials" in response.data
    assert outbox.count("login") == 0


def test_unknown_user_sends_no_email(client, outbox):
    response = password_login(client, username="ghost")

    assert b"Invalid credentials" in response.data
    assert outbox.count("login") == 0


def test_error_message_does_not_reveal_which_check_failed(client, outbox):
    make_user(outbox, "unverified", "u@example.com", verified=False)
    make_user(outbox, "pending", "p@example.com", pending_institution=True)
    make_user(outbox)

    messages = set()
    for username, password in [
        ("unverified", PASSWORD),
        ("pending", PASSWORD),
        ("alice", "WrongPassword"),
        ("ghost", PASSWORD),
    ]:
        page = password_login(client, username, password).data
        messages.add(re.search(rb"Invalid credentials[^<]*", page).group())

    assert len(messages) == 1


def test_wrong_otp_rejected_then_correct_accepted(client, outbox):
    make_user(outbox)
    password_login(client)
    code = outbox.last("login")

    response = submit_otp(client, wrong_code(code))
    assert response.status_code == 200
    assert b"Invalid or expired login code" in response.data
    assert client.get("/dashboard").status_code == 302

    response = submit_otp(client, code)
    assert response.headers["Location"].endswith("/dashboard")
    assert client.get("/dashboard").status_code == 200


@pytest.mark.parametrize("bad", ["", "12345", "1234567", "abcdef", "12 456"])
def test_malformed_otp_rejected(client, outbox, bad):
    make_user(outbox)
    password_login(client)

    response = submit_otp(client, bad)

    assert b"Invalid or expired login code" in response.data
    assert client.get("/dashboard").status_code == 302


def test_otp_is_single_use(client, outbox):
    make_user(outbox)
    password_login(client)
    code = outbox.last("login")

    assert submit_otp(client, code).headers["Location"].endswith("/dashboard")

    # Replay the same code in a fresh browser session.
    second = client.application.test_client()
    password_login(second)
    allow_resend(second)
    response = submit_otp(second, code)
    assert b"Invalid or expired login code" in response.data


def test_attempt_limit_locks_challenge_until_resend(client, outbox):
    make_user(outbox)
    password_login(client)
    code = outbox.last("login")

    for _ in range(MAX_ATTEMPTS):
        submit_otp(client, wrong_code(code))

    # Even the right code is refused once attempts are exhausted.
    response = submit_otp(client, code)
    assert b"Invalid or expired login code" in response.data
    assert client.get("/dashboard").status_code == 302

    # A fresh code restores access.
    allow_resend(client)
    client.post("/resend-login-otp")
    new_code = outbox.last("login")
    response = submit_otp(client, new_code)
    assert response.headers["Location"].endswith("/dashboard")


def test_expired_otp_rejected(client, outbox):
    make_user(outbox)
    password_login(client)
    code = outbox.last("login")

    connection = db_connection.get_connection()
    connection.execute(
        "UPDATE email_otps SET expires_at = ? WHERE purpose = 'login'",
        (int(time.time()) - 1,)
    )
    connection.commit()
    connection.close()

    response = submit_otp(client, code)
    assert b"Invalid or expired login code" in response.data
    assert client.get("/dashboard").status_code == 302


def test_resend_cooldown_blocks_rapid_requests(client, outbox):
    make_user(outbox)
    password_login(client)
    assert outbox.count("login") == 1

    response = client.post("/resend-login-otp", follow_redirects=True)

    assert b"Please wait" in response.data
    assert outbox.count("login") == 1


def test_resend_after_cooldown_invalidates_old_code(client, outbox):
    make_user(outbox)
    password_login(client)
    old_code = outbox.last("login")

    allow_resend(client)
    response = client.post("/resend-login-otp", follow_redirects=True)
    assert b"New login code sent" in response.data
    assert outbox.count("login") == 2
    new_code = outbox.last("login")

    # Old challenge is no longer the one tied to the session.
    response = submit_otp(client, old_code)
    if old_code != new_code:
        assert b"Invalid or expired login code" in response.data

    response = submit_otp(client, new_code)
    assert response.headers["Location"].endswith("/dashboard")


def test_old_challenge_consumed_after_resend(client, outbox):
    user_id = make_user(outbox)
    password_login(client)
    with client.session_transaction() as sess:
        old_challenge = sess["pending_login_challenge"]
    old_code = outbox.last("login")

    allow_resend(client)
    client.post("/resend-login-otp")

    assert not verify_email_otp(old_challenge, old_code, user_id=user_id)


def test_verify_login_requires_password_step(client):
    response = client.get("/verify-login")
    assert response.status_code == 302
    assert response.headers["Location"].endswith("/login")

    response = client.post("/verify-login", data={"otp": "123456"})
    assert response.headers["Location"].endswith("/login")

    response = client.post("/resend-login-otp")
    assert response.headers["Location"].endswith("/login")


def test_pending_login_session_expires(client, outbox):
    make_user(outbox)
    password_login(client)
    code = outbox.last("login")

    with client.session_transaction() as sess:
        sess["pending_login_started_at"] = int(time.time()) - 3600

    response = submit_otp(client, code)
    assert response.headers["Location"].endswith("/login")
    assert client.get("/dashboard").status_code == 302


def test_smtp_failure_on_login_allows_resend(client, outbox):
    make_user(outbox)
    outbox.fail = True

    response = password_login(client)
    assert response.headers["Location"].endswith("/verify-login")
    assert outbox.count("login") == 0

    # Cannot log in without a code.
    response = submit_otp(client, "123456")
    assert response.headers["Location"].endswith("/verify-login")
    assert client.get("/dashboard").status_code == 302

    # Mail service recovers; resend works immediately (nothing was sent).
    outbox.fail = False
    client.post("/resend-login-otp")
    assert outbox.count("login") == 1
    response = submit_otp(client, outbox.last("login"))
    assert response.headers["Location"].endswith("/dashboard")


def test_login_success_is_audited(client, outbox):
    user_id = make_user(outbox)
    password_login(client)
    submit_otp(client, outbox.last("login"))

    connection = db_connection.get_connection()
    row = connection.execute(
        "SELECT user_id FROM audit_logs WHERE action = 'USER_LOGIN_EMAIL_OTP'"
    ).fetchone()
    connection.close()

    assert row is not None
    assert row["user_id"] == user_id


def test_failed_otp_is_not_audited_as_login(client, outbox):
    make_user(outbox)
    password_login(client)
    submit_otp(client, wrong_code(outbox.last("login")))

    connection = db_connection.get_connection()
    count = connection.execute(
        "SELECT COUNT(*) AS c FROM audit_logs"
        " WHERE action = 'USER_LOGIN_EMAIL_OTP'"
    ).fetchone()["c"]
    connection.close()

    assert count == 0


def test_session_is_reset_between_users(client, outbox):
    make_user(outbox)
    make_user(outbox, "bob", "bob@example.com")

    password_login(client, "alice")
    alice_code = outbox.last("login")
    # Starting a new password login discards alice's pending session.
    password_login(client, "bob")
    bob_code = outbox.last("login")

    response = submit_otp(client, alice_code)
    if alice_code != bob_code:
        assert b"Invalid or expired login code" in response.data

    submit_otp(client, bob_code)
    with client.session_transaction() as sess:
        assert sess["username"] == "bob"


def test_logged_in_user_is_redirected_away_from_login(client, outbox):
    make_user(outbox)
    password_login(client)
    submit_otp(client, outbox.last("login"))

    response = client.get("/login")
    assert response.headers["Location"].endswith("/dashboard")


def test_recovery_then_login_end_to_end(client, outbox):
    # Registration email fails, account stays unverified.
    outbox.fail = True
    client.post("/register", data={
        "username": "alice",
        "email": "alice@example.com",
        "password": PASSWORD,
        "institution_id": "1",
    })
    outbox.fail = False
    client.post("/logout")

    # Cannot log in yet.
    response = password_login(client)
    assert b"Invalid credentials" in response.data

    # Recover the pending registration and verify the email.
    client.post("/recover-registration", data={
        "username": "alice", "email": "alice@example.com"
    })
    assert outbox.count("registration") == 1
    client.post(
        "/verify-registration", data={"otp": outbox.last("registration")}
    )

    # Now the full two-step login works.
    password_login(client)
    response = submit_otp(client, outbox.last("login"))
    assert response.headers["Location"].endswith("/dashboard")
    assert client.get("/dashboard").status_code == 200
