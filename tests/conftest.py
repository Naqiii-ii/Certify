import pytest

import certify.database.connection as db_connection
from certify.database.schema import create_tables
from certify.server.app import create_app


def _create_user(username, role, institution_id=None):
    connection = db_connection.get_connection()
    cursor = connection.execute(
        """
        INSERT INTO users (
            institution_id, username, password_hash, role,
            email, email_verified, is_active
        ) VALUES (?, ?, 'unused-hash', ?, ?, 1, 1)
        """,
        (institution_id, username, role, f"{username}@example.com")
    )
    connection.commit()
    user_id = cursor.lastrowid
    connection.close()
    return user_id


def create_student(institution_id, student_number, email,
                   full_name="Test Student", status="active"):
    connection = db_connection.get_connection()
    cursor = connection.execute(
        """
        INSERT INTO students (
            institution_id, student_number, full_name, email, status
        ) VALUES (?, ?, ?, ?, ?)
        """,
        (institution_id, student_number, full_name, email.lower(), status)
    )
    connection.commit()
    student_id = cursor.lastrowid
    connection.close()
    return student_id


def link_affiliation(user_id, institution_id, student_id):
    """Test helper: records an already-verified affiliation."""
    connection = db_connection.get_connection()
    connection.execute(
        "INSERT INTO user_affiliations (user_id, institution_id, student_id)"
        " VALUES (?, ?, ?)",
        (user_id, institution_id, student_id)
    )
    connection.commit()
    connection.close()


def login_as(client, user_id, username, role):
    """Place an already-authenticated session on a test client."""
    with client.session_transaction() as sess:
        sess["user_id"] = user_id
        sess["username"] = username
        sess["role"] = role


@pytest.fixture
def app_db(tmp_path, monkeypatch):
    """Isolated database with one approved institution."""
    monkeypatch.setattr(
        db_connection, "DATABASE_PATH", tmp_path / "app_test.db"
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
def make_client(app_db):
    def factory():
        app = create_app()
        app.config["TESTING"] = True
        return app.test_client()

    return factory


@pytest.fixture
def unaffiliated_client(app_db, make_client):
    """Logged-in verifier whose university has NOT been verified."""
    user_id = _create_user("regular", "verifier", institution_id=1)
    client = make_client()
    login_as(client, user_id, "regular", "verifier")
    return client


@pytest.fixture
def user_client(app_db, make_client):
    """Logged-in verifier with a verified university affiliation."""
    user_id = _create_user("regular", "verifier", institution_id=1)
    student_id = create_student(1, "S-001", "regular@example.com")
    link_affiliation(user_id, 1, student_id)
    client = make_client()
    login_as(client, user_id, "regular", "verifier")
    return client


@pytest.fixture
def admin_client(app_db, make_client):
    """Client logged in as an administrator."""
    user_id = _create_user("boss", "admin")
    client = make_client()
    login_as(client, user_id, "boss", "admin")
    return client
