import io

import pytest

from certify.services import student_service as ss
from tests.conftest import (
    PASSWORD, create_institution, create_student_record, create_user, db,
    full_login, login_as,
)
from tests.test_university_applications import query

STUDENT_FORM = {
    "full_name": "Sara  Ahmed", "student_number": "CS-101",
    "email": "Sara@Student.example.edu", "username": "sara101",
    "password": "StudentPass123",
}


@pytest.fixture
def roster(university):
    create_student_record(university, "CS-101", "Sara Ahmed",
                          "sara@student.example.edu")
    return university


def register(client, university, **override):
    data = dict(STUDENT_FORM, institution_id=university)
    data.update(override)
    return client.post("/register/student", data=data)


# ------------------------------------------------------- registration

def test_pages_render(public_client, roster):
    assert public_client.get("/register").status_code == 200
    page = public_client.get("/register/student")
    assert page.status_code == 200 and b"Approved University" in page.data


def test_registration_binds_account_to_roster_row(public_client, roster, outbox):
    r = register(public_client, roster)
    assert r.status_code == 302
    s = query("SELECT * FROM students")[0]
    assert s["registration_status"] == "pending" and s["user_id"]
    u = query("SELECT * FROM users WHERE user_id=?", (s["user_id"],))[0]
    assert u["role"] == "student" and u["institution_id"] == roster
    assert u["email"] == "sara@student.example.edu"   # roster email, OTP goes there
    assert outbox.messages[-1]["recipient"] == "sara@student.example.edu"


@pytest.mark.parametrize("override", [
    {"full_name": "Someone Else"}, {"student_number": "CS-999"},
    {"email": "other@student.example.edu"},
])
def test_mismatched_details_rejected_generically(public_client, roster, outbox,
                                                 override):
    r = register(public_client, roster, **override)
    assert r.status_code == 200 and b"could not match" in r.data
    assert query("SELECT COUNT(*) AS n FROM users")[0]["n"] == 0


def test_cannot_claim_a_record_twice(public_client, make_client, roster, outbox):
    register(public_client, roster)
    r = register(make_client(), roster, username="thief")
    assert b"could not match" in r.data
    assert query("SELECT COUNT(*) AS n FROM users")[0]["n"] == 1


def test_wrong_university_cannot_use_other_roster(public_client, roster, outbox):
    other = create_institution(number="OTHER-9", name="Other University")
    r = register(public_client, other)
    assert b"could not match" in r.data


def test_unapproved_closed_or_bad_university(public_client, roster, outbox):
    pending = create_institution(number="PEND-1", status="pending")
    assert b"approved university" in register(public_client, pending).data
    db("UPDATE institutions SET accepts_registrations=0 WHERE institution_id=?",
       (roster,))
    assert b"not accepting" in register(public_client, roster).data
    assert b"Please select your university" in register(
        public_client, roster, institution_id="abc").data


def test_inactive_roster_row_cannot_register(public_client, roster, outbox):
    db("UPDATE students SET status='inactive'")
    assert b"could not match" in register(public_client, roster).data


@pytest.mark.parametrize("override", [
    {"password": "short"}, {"username": "x"}, {"email": "bad"}])
def test_validation(public_client, roster, outbox, override):
    register(public_client, roster, **override)
    assert query("SELECT COUNT(*) AS n FROM users")[0]["n"] == 0
    assert query("SELECT registration_status FROM students")[0][
        "registration_status"] == "unclaimed"


def test_duplicate_username_leaves_row_unclaimed(public_client, roster, outbox):
    create_user("student", "sara101", roster, email="x@x.com")
    register(public_client, roster)
    assert query("SELECT registration_status FROM students")[0][
        "registration_status"] == "unclaimed"


def test_student_registration_rate_limited(public_client, roster, outbox):
    for _ in range(15):
        register(public_client, roster, student_number="nope")
    assert register(public_client, roster).status_code == 429


def test_csrf_enforced(public_client, roster):
    assert public_client.post("/register/student", data=dict(
        STUDENT_FORM, institution_id=roster), skip_csrf=True).status_code == 400


# ----------------------------------------------------- end to end flow

def test_full_flow_roster_register_verify_approve_login(
        university_admin_client, make_client, outbox, university):
    admin = university_admin_client
    admin.post("/university/students/add", data={
        "student_number": "E-1", "full_name": "Eve Tester",
        "email": "eve@students.edu"})
    student = make_client()
    register(student, university, student_number="E-1",
             full_name="eve tester", email="eve@students.edu",
             username="eve1")
    student.post("/verify-registration", data={"otp": outbox.last("registration")})

    # approval needs the verified email
    sid = query("SELECT student_id FROM students WHERE student_number='E-1'")[0]["student_id"]
    assert b"Eve Tester" in admin.get("/university/requests").data
    admin.post(f"/university/students/{sid}/approve", data={"note": ""})
    assert query("SELECT registration_status FROM students WHERE student_id=?",
                 (sid,))[0]["registration_status"] == "approved"
    assert outbox.notifications[-1]["recipient"] == "eve@students.edu"

    r = full_login(student, "eve1", outbox, password=STUDENT_FORM["password"])
    page = student.get("/student")
    assert page.status_code == 200 and b"approved" in page.data


def test_pending_student_sees_status_and_cannot_see_staff_pages(
        make_client, roster, outbox):
    c = make_client()
    register(c, roster)
    c.post("/verify-registration", data={"otp": outbox.last("registration")})
    full_login(c, "sara101", outbox, password=STUDENT_FORM["password"])
    assert b"pending" in c.get("/student").data
    for path in ("/university", "/ceo", "/university/students"):
        assert c.get(path).status_code == 403


def test_approve_requires_verified_email(university_admin_client, make_client,
                                         roster, outbox):
    c = make_client()
    register(c, roster)
    sid = query("SELECT student_id FROM students")[0]["student_id"]
    university_admin_client.post(f"/university/students/{sid}/approve")
    assert query("SELECT registration_status FROM students")[0][
        "registration_status"] == "pending"


def test_reject_with_reason(university_admin_client, make_client, roster, outbox):
    c = make_client()
    register(c, roster)
    c.post("/verify-registration", data={"otp": outbox.last("registration")})
    sid = query("SELECT student_id FROM students")[0]["student_id"]
    university_admin_client.post(f"/university/students/{sid}/reject",
                                 data={"note": "Wrong program"})
    assert query("SELECT registration_status FROM students")[0][
        "registration_status"] == "rejected"
    assert "Wrong program" in outbox.notifications[-1]["body"]
    assert "STUDENT_REJECTED" in [r["action"] for r in query(
        "SELECT action FROM audit_logs")]


# -------------------------------------------------------------- roster

def test_csv_import_scoped_and_safe(university_admin_client, university):
    other = create_institution(number="O-5", name="Other")
    csv_data = ("student_number,full_name,email,institution_id\n"
                f"A1,Ann One,ann@x.edu,{other}\n"
                "A1,Dup,dup@x.edu,\n"
                "A2,,bad,\n"
                "A3,Cy Three,cy@x.edu,\n")
    r = university_admin_client.post(
        "/university/students/import",
        data={"file": (io.BytesIO(csv_data.encode()), "r.csv")},
        content_type="multipart/form-data", follow_redirects=True)
    assert b"2 students added, 2 skipped" in r.data
    rows = query("SELECT student_number, institution_id FROM students")
    assert {x["institution_id"] for x in rows} == {university}  # never 'other'


@pytest.mark.parametrize("payload", [b"a,b\n1,2\n", b"\xff\xfe bad"])
def test_csv_import_rejects_bad_files(university_admin_client, payload):
    r = university_admin_client.post(
        "/university/students/import",
        data={"file": (io.BytesIO(payload), "r.csv")},
        content_type="multipart/form-data", follow_redirects=True)
    assert query("SELECT COUNT(*) AS n FROM students")[0]["n"] == 0
    assert b"error" in r.data or b"CSV" in r.data


def test_csv_row_limit(university_admin_client, university):
    big = "student_number,full_name,email\n" + "".join(
        f"R{i},N{i},n{i}@x.edu\n" for i in range(ss.MAX_CSV_ROWS + 1))
    with pytest.raises(ValueError):
        ss.import_students_csv(university_admin_client.user_id, big)


def test_add_student_duplicates_and_validation(university_admin_client):
    uid = university_admin_client.user_id
    ss.add_student(uid, "Z-1", "Zed", "z@x.edu")
    with pytest.raises(ValueError):
        ss.add_student(uid, "Z-1", "Zed", "z@x.edu")
    with pytest.raises(ValueError):
        ss.add_student(uid, "Z-2", "Zed", "bad")


# ------------------------------------------------ isolation (IDOR) tests

@pytest.fixture
def two_universities(make_client):
    a, b = create_institution(number="A-1", name="Uni A"), create_institution(
        number="B-1", name="Uni B")
    admin_a = create_user("university_admin", "admin_a", a)
    admin_b = create_user("university_admin", "admin_b", b, can_manage_admins=1)
    stu_b_user = create_user("student", "stud_b", b)
    stu_b = create_student_record(b, "B-100", "B Student", "b@x.edu",
                                  user_id=stu_b_user,
                                  registration_status="pending")
    client = make_client()
    login_as(client, admin_a)
    return client, admin_a, admin_b, stu_b, a, b


def test_admin_cannot_act_on_other_universitys_student(two_universities):
    client, _, _, stu_b, a, b = two_universities
    for action in ("approve", "reject", "deactivate", "remove"):
        client.post(f"/university/students/{stu_b}/{action}")
    assert query("SELECT status, registration_status FROM students "
                 "WHERE student_id=?", (stu_b,))[0] == {
        "status": "active", "registration_status": "pending"}


def test_admin_lists_never_leak_other_university(two_universities):
    client, *_ = two_universities
    for path in ("/university/students", "/university/requests",
                 "/university/audit", "/university/certificates"):
        body = client.get(path).data
        assert b"B Student" not in body and b"B-100" not in body


def test_audit_view_is_scoped_even_with_forged_filter(two_universities):
    client, admin_a, admin_b, stu_b, a, b = two_universities
    from certify.services.audit_service import list_audit_logs
    db("INSERT INTO audit_logs (user_id, action, details, institution_id) "
       "VALUES (?, 'SECRET_B', 'only B', ?)", (admin_b, b))
    logs = list_audit_logs(admin_a, institution_id=b)
    assert all(l["institution_id"] == a for l in logs)
    assert b"SECRET_B" not in client.get(f"/university/audit?institution_id={b}").data


def test_admin_cannot_manage_admins_without_permission(two_universities):
    client, admin_a, admin_b, *_ = two_universities
    assert client.get("/university/admins").status_code == 403
    assert client.post("/university/admins/create", data={
        "username": "sneaky", "email": "s@x.edu", "full_name": "S",
        "password": "LongPassword12"}).status_code == 403
    assert client.post(f"/university/admins/{admin_b}/remove").status_code == 403


def test_permitted_admin_page_and_cross_university_block(make_client):
    a, b = create_institution(number="A-2"), create_institution(number="B-2")
    boss = create_user("university_admin", "boss_a", a, can_manage_admins=1)
    other = create_user("university_admin", "other_b", b)
    colleague = create_user("university_admin", "col_a", a)
    c = make_client()
    login_as(c, boss)
    assert c.get("/university/admins").status_code == 200
    c.post(f"/university/admins/{other}/remove")
    assert query("SELECT removed_at FROM users WHERE user_id=?", (other,))[0][
        "removed_at"] is None
    c.post(f"/university/admins/{colleague}/deactivate")
    assert query("SELECT is_active FROM users WHERE user_id=?", (colleague,))[0][
        "is_active"] == 0


def test_profile_edit_cannot_change_protected_fields(university_admin_client,
                                                     university):
    university_admin_client.post("/university/profile", data={
        "contact_phone": "123", "address": "A", "website": "https://u.edu",
        "description": "D", "institution_name": "HACK",
        "status": "removed", "registration_number": "HACK"})
    row = query("SELECT * FROM institutions WHERE institution_id=?",
                (university,))[0]
    assert row["contact_phone"] == "123"
    assert row["institution_name"] == "Approved University"
    assert row["status"] == "approved" and row["registration_number"] == "REG-001"
    assert b"must start" in university_admin_client.post(
        "/university/profile", data={"contact_phone": "1",
                                     "website": "javascript:x"},
        follow_redirects=True).data


def test_student_cannot_use_admin_posts(student_client, university):
    sid = query("SELECT student_id FROM students")[0]["student_id"]
    assert student_client.post(f"/university/students/{sid}/remove").status_code == 403
    assert student_client.post("/university/students/add", data={
        "student_number": "X", "full_name": "X", "email": "x@x.edu"}).status_code == 403


def test_suspended_university_blocks_admin_dashboard(university_admin_client,
                                                     university):
    db("UPDATE institutions SET status='suspended'")
    assert university_admin_client.get("/university").status_code == 403


def test_overview_pages_render(university_admin_client):
    for p in ("/university", "/university/profile", "/university/students",
              "/university/requests", "/university/certificates",
              "/university/audit"):
        assert university_admin_client.get(p).status_code == 200


def test_unknown_actions_404(university_admin_client, student_client):
    assert university_admin_client.post("/university/students/1/nuke").status_code == 404
