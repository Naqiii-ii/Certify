import secrets

import pytest
from flask.testing import FlaskClient
from werkzeug.security import generate_password_hash

import certify.database.connection as db_connection
from certify.database.schema import create_tables
from certify.server.app import create_app

PASSWORD = "StrongPassword123"
_PASSWORD_HASH = generate_password_hash(PASSWORD)


class CsrfClient(FlaskClient):
    """Test client that behaves like a browser: it submits the CSRF token
    stored in its session. Pass skip_csrf=True to send none."""

    def open(self, *args, **kwargs):
        skip = kwargs.pop("skip_csrf", False)

        if kwargs.get("method", "GET").upper() in ("POST", "PUT", "PATCH", "DELETE") \
                and not skip and isinstance(kwargs.get("data", {}), dict):
            with self.session_transaction() as sess:
                token = sess.setdefault("csrf_token", secrets.token_hex(32))

            data = dict(kwargs.get("data") or {})
            data.setdefault("csrf_token", token)
            kwargs["data"] = data

        return super().open(*args, **kwargs)

    def post(self, *args, **kwargs):
        kwargs["method"] = "POST"
        return self.open(*args, **kwargs)


class Outbox:
    """Captures OTP emails instead of sending them through SMTP."""

    def __init__(self):
        self.messages = []
        self.notifications = []
        self.fail = False

    def send(self, recipient, otp, purpose="login"):
        if self.fail:
            raise RuntimeError("SMTP down")
        self.messages.append(
            {"recipient": recipient, "otp": otp, "purpose": purpose}
        )

    def notify(self, recipient, subject, body):
        self.notifications.append(
            {"recipient": recipient, "subject": subject, "body": body}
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


def db(sql, params=()):
    """Run one statement against the test database."""
    connection = db_connection.get_connection()
    cursor = connection.execute(sql, params)
    connection.commit()
    rows = cursor.fetchall() if cursor.description else None
    last = cursor.lastrowid
    connection.close()
    return rows if rows is not None else last


def create_institution(name="Approved University", number="REG-001",
                       status="approved"):
    return db(
        "INSERT INTO institutions (institution_name, registration_number,"
        " status) VALUES (?, ?, ?)", (name, number, status)
    )


def create_user(role, username, institution_id=None, email=None,
                email_verified=1, is_active=1, full_name=None,
                can_manage_admins=0):
    return db(
        """
        INSERT INTO users (institution_id, username, password_hash, role,
                           email, email_verified, is_active, full_name,
                           can_manage_admins)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (institution_id, username, _PASSWORD_HASH, role,
         email or f"{username}@example.com", email_verified, is_active,
         full_name or username.title(), can_manage_admins)
    )


def create_student_record(institution_id, student_number, full_name,
                          email, status="active", user_id=None,
                          registration_status=None):
    if registration_status is None:
        registration_status = "approved" if user_id else "unclaimed"

    return db(
        """
        INSERT INTO students (institution_id, student_number, full_name,
                              email, status, registration_status, user_id)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (institution_id, student_number, full_name, email.lower(), status,
         registration_status, user_id)
    )


def login_as(client, user_id, username=None, role=None):
    """Put an already-authenticated session on a test client.

    Only the user id is stored; the role is always read from the
    database, exactly as in production.
    """
    with client.session_transaction() as sess:
        sess["user_id"] = user_id


def full_login(client, username, outbox, password=PASSWORD):
    """Sign in through the real password + email-OTP pages."""
    client.post("/login", data={"username": username, "password": password})
    response = client.post("/verify-login", data={"otp": outbox.last("login")})
    return response


@pytest.fixture
def outbox(monkeypatch):
    box = Outbox()
    monkeypatch.setattr(
        "certify.services.email_auth_service.send_otp_email", box.send
    )
    monkeypatch.setattr(
        "certify.services.notification_service.send_email", box.notify,
        raising=False
    )
    return box


@pytest.fixture
def app_db(tmp_path, monkeypatch):
    """Isolated, fully migrated database. Starts empty."""
    monkeypatch.setattr(
        db_connection, "DATABASE_PATH", tmp_path / "app_test.db"
    )
    import certify.security.master_key as master_key
    import certify.services.certificate_issue_service as issue_service
    import certify.services.key_service as key_service
    monkeypatch.setattr(master_key, "STORAGE_DIR", tmp_path)
    monkeypatch.setattr(master_key, "MASTER_KEY_PATH", tmp_path / "master.key")
    monkeypatch.setattr(key_service, "KEY_STORAGE_DIR", tmp_path / "keys")
    monkeypatch.setattr(issue_service, "PDF_DIRECTORY", tmp_path / "pdfs")
    monkeypatch.setenv("CERTIFY_OTP_SECRET", "test-otp-secret")
    monkeypatch.setenv("CERTIFY_SECRET_KEY", "test-session-secret")
    create_tables()
    return tmp_path


@pytest.fixture
def make_client(app_db):
    def factory():
        app = create_app()
        app.config["TESTING"] = True
        app.test_client_class = CsrfClient
        return app.test_client()

    return factory


@pytest.fixture
def public_client(make_client):
    return make_client()


@pytest.fixture
def university(app_db):
    """An approved university (institution_id)."""
    return create_institution()


@pytest.fixture
def ceo_client(app_db, make_client):
    user_id = create_user("ceo", "boss")
    client = make_client()
    login_as(client, user_id)
    client.user_id = user_id
    return client


@pytest.fixture
def university_admin_client(app_db, make_client, university):
    user_id = create_user("university_admin", "registrar", university)
    client = make_client()
    login_as(client, user_id)
    client.user_id = user_id
    client.institution_id = university
    return client


@pytest.fixture
def student_client(app_db, make_client, university):
    user_id = create_user("student", "scholar", university,
                          email="scholar@example.com")
    student_id = create_student_record(
        university, "S-001", "Scholar", "scholar@example.com",
        user_id=user_id
    )
    client = make_client()
    login_as(client, user_id)
    client.user_id = user_id
    client.student_id = student_id
    client.institution_id = university
    return client
