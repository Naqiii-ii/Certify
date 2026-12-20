import pytest

from certify.database.connection import get_connection
from certify.services.settings_service import update_setting
from tests.conftest import PASSWORD, create_user, db

FORM = {
    "university_name": "Northern Institute of Technology",
    "registration_number": "NIT-2026-01",
    "official_email": "Registrar@NIT.example.edu",
    "contact_phone": "+92 300 1234567",
    "address": "1 Campus Road",
    "website": "https://nit.example.edu",
    "description": "A technology university.",
    "representative_name": "Dr. Amina Khan",
    "username": "aminakhan",
    "password": "VeryStrongPass1",
}


def query(sql, params=()):
    c = get_connection()
    try:
        return [dict(r) for r in c.execute(sql, params).fetchall()]
    finally:
        c.close()


def apply(client, **override):
    data = dict(FORM)
    data.update(override)
    return client.post("/register/university", data=data)


def test_form_renders(public_client):
    page = public_client.get("/register/university")
    assert page.status_code == 200
    assert b"csrf_token" in page.data


def test_application_creates_pending_inactive_records(public_client, outbox):
    response = apply(public_client)
    assert response.status_code == 302
    assert response.headers["Location"].endswith("/verify-registration")

    uni = query("SELECT * FROM institutions")[0]
    assert uni["status"] == "pending"
    assert uni["official_email"] == "registrar@nit.example.edu"

    user = query("SELECT * FROM users")[0]
    assert user["role"] == "university_admin" and user["is_active"] == 0
    assert user["email_verified"] == 0
    assert user["institution_id"] == uni["institution_id"]
    assert user["password_hash"] != FORM["password"]

    app_row = query("SELECT * FROM university_applications")[0]
    assert app_row["status"] == "awaiting_verification"

    # The OTP goes to the official email.
    assert outbox.messages[-1]["recipient"] == "registrar@nit.example.edu"


def test_otp_moves_application_to_pending_but_account_stays_inactive(
        public_client, outbox):
    apply(public_client)
    public_client.post("/verify-registration",
                       data={"otp": outbox.last("registration")})
    assert query("SELECT status FROM university_applications")[0]["status"] == "pending"
    assert query("SELECT is_active, email_verified FROM users")[0] == {
        "is_active": 0, "email_verified": 1}
    assert query("SELECT status FROM institutions")[0]["status"] == "pending"


def test_unapproved_applicant_cannot_log_in(public_client, outbox):
    apply(public_client)
    public_client.post("/verify-registration",
                       data={"otp": outbox.last("registration")})
    before = len(outbox.messages)
    response = public_client.post("/login", data={
        "username": FORM["username"], "password": FORM["password"]})
    assert response.status_code in (200, 302)
    assert len(outbox.messages) == before  # no login OTP was issued
    assert not response.headers.get("Location", "").endswith("/verify-login")


def test_pending_university_not_listed_for_students(public_client, outbox):
    from certify.services.registration_service import get_approved_institutions
    apply(public_client)
    assert get_approved_institutions() == []


@pytest.mark.parametrize("field", [
    "university_name", "registration_number", "official_email",
    "contact_phone", "representative_name", "username", "password"])
def test_required_fields(public_client, outbox, field):
    apply(public_client, **{field: ""})
    assert query("SELECT * FROM institutions") == []
    assert query("SELECT * FROM users") == []


@pytest.mark.parametrize("override", [
    {"official_email": "not-an-email"},
    {"password": "short"},
    {"username": "bad name!"},
    {"website": "javascript:alert(1)"},
    {"university_name": "x" * 500},
])
def test_invalid_values_rejected_atomically(public_client, outbox, override):
    apply(public_client, **override)
    assert query("SELECT * FROM institutions") == []
    assert query("SELECT * FROM users") == []
    assert query("SELECT * FROM university_applications") == []


def test_duplicates_rejected_without_partial_records(public_client, outbox):
    apply(public_client)
    other = public_client.application.test_client()
    # same registration number, different everything else
    r = apply(public_client, username="other", official_email="o@x.edu")
    assert query("SELECT COUNT(*) AS n FROM institutions")[0]["n"] == 1
    assert query("SELECT COUNT(*) AS n FROM users")[0]["n"] == 1
    assert b"already registered" in r.data
    # same username, new registration number
    r = apply(public_client, registration_number="NEW-1",
              official_email="n@x.edu")
    assert query("SELECT COUNT(*) AS n FROM institutions")[0]["n"] == 1


def test_registration_closed_setting(public_client, outbox, app_db):
    ceo = create_user("ceo", "boss")
    update_setting(ceo, "university_registration_open", 0)
    r = apply(public_client)
    assert b"currently closed" in r.data
    assert query("SELECT * FROM institutions") == []
    update_setting(ceo, "university_registration_open", 1)
    assert apply(public_client).status_code == 302


def test_per_ip_rate_limit(public_client, outbox):
    for i in range(5):
        apply(public_client, registration_number=f"R{i}",
              username=f"user{i}", official_email=f"u{i}@x.edu")
    r = apply(public_client, registration_number="R9",
              username="user9", official_email="u9@x.edu")
    assert r.status_code == 429
    assert query("SELECT COUNT(*) AS n FROM institutions")[0]["n"] == 5


def test_csrf_required(public_client, outbox):
    r = public_client.post("/register/university", data=dict(FORM),
                           skip_csrf=True)
    assert r.status_code == 400
    assert query("SELECT * FROM institutions") == []


def test_input_is_escaped_on_redisplay(public_client, outbox):
    r = apply(public_client, university_name='"><script>alert(1)</script>',
              official_email="bad")
    assert b"<script>alert(1)</script>" not in r.data


def test_sql_injection_text_is_stored_as_data(public_client, outbox):
    apply(public_client, university_name="x'); DROP TABLE users;--")
    assert query("SELECT COUNT(*) AS n FROM users")[0]["n"] == 1
    assert "DROP TABLE" in query("SELECT institution_name FROM institutions")[0]["institution_name"]


def test_email_delivery_failure_keeps_application_and_allows_resend(
        public_client, outbox):
    outbox.fail = True
    r = apply(public_client)
    assert r.status_code == 302
    assert query("SELECT status FROM university_applications")[0]["status"] == "awaiting_verification"
    outbox.fail = False
    public_client.application.config  # session still holds the pending user
    r = public_client.post("/resend-registration-otp")
    assert outbox.last("registration") is not None


def test_logged_in_user_is_redirected(app_db, make_client):
    from tests.conftest import login_as
    c = make_client()
    login_as(c, create_user("ceo", "boss"))
    assert c.get("/register/university").status_code == 302
