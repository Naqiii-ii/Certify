import pytest

from certify.database.connection import get_connection
from certify.services import account_service as acc
from certify.services import ceo_service as ceo
from certify.services.university_application_service import (
    submit_university_application,
)
from tests.conftest import (
    create_institution, create_student_record, create_user, db,
)
from tests.test_university_applications import FORM, query


@pytest.fixture
def boss(app_db):
    return create_user("ceo", "boss")


def make_application(outbox, verified=True, suffix="1"):
    form = dict(FORM, registration_number=f"R-{suffix}",
                username=f"rep{suffix}", official_email=f"rep{suffix}@u.edu",
                university_name=f"Uni {suffix}")
    result = submit_university_application(form)
    if verified:
        db("UPDATE university_applications SET status='pending' "
           "WHERE user_id=?", (result["user_id"],))
    app_id = query("SELECT application_id FROM university_applications "
                   "WHERE user_id=?", (result["user_id"],))[0]["application_id"]
    return app_id, result


def audit_actions():
    return [r["action"] for r in query("SELECT action FROM audit_logs")]


# ----------------------------------------------------- applications

def test_approve_activates_university_and_admin_atomically(boss, outbox):
    app_id, r = make_application(outbox)
    assert ceo.approve_application(boss, app_id, "ok")
    assert query("SELECT status FROM institutions WHERE institution_id=?",
                 (r["institution_id"],))[0]["status"] == "approved"
    u = query("SELECT role,is_active FROM users WHERE user_id=?",
              (r["user_id"],))[0]
    assert u == {"role": "university_admin", "is_active": 1}
    a = query("SELECT * FROM university_applications")[0]
    assert a["status"] == "approved" and a["reviewed_by"] == boss
    assert "UNIVERSITY_APPROVED" in audit_actions()
    assert outbox.notifications[-1]["recipient"] == "rep1@u.edu"


def test_reject_keeps_everything_inactive_and_emails_reason(boss, outbox):
    app_id, r = make_application(outbox)
    ceo.reject_application(boss, app_id, "Documents missing")
    assert query("SELECT status FROM institutions")[0]["status"] == "rejected"
    assert query("SELECT is_active FROM users WHERE user_id=?",
                 (r["user_id"],))[0]["is_active"] == 0
    assert "Documents missing" in outbox.notifications[-1]["body"]
    assert "UNIVERSITY_REJECTED" in audit_actions()


def test_cannot_review_unverified_or_twice(boss, outbox):
    app_id, _ = make_application(outbox, verified=False)
    with pytest.raises(ValueError):
        ceo.approve_application(boss, app_id)
    app2, _ = make_application(outbox, suffix="2")
    ceo.approve_application(boss, app2)
    with pytest.raises(ValueError):
        ceo.reject_application(boss, app2)
    with pytest.raises(ValueError):
        ceo.approve_application(boss, 9999)


def test_only_active_ceo_may_review(app_db, outbox):
    app_id, r = make_application(outbox)
    uni = create_institution(number="X-1")
    admin = create_user("university_admin", "adm", uni)
    student = create_user("student", "stu", uni)
    dead = create_user("ceo", "deadceo", is_active=0)
    for who in (admin, student, dead, 424242):
        with pytest.raises(PermissionError):
            ceo.approve_application(who, app_id)
    assert query("SELECT status FROM institutions WHERE institution_id=?",
                 (r["institution_id"],))[0]["status"] == "pending"


def test_email_failure_does_not_undo_approval(boss, outbox, monkeypatch):
    app_id, r = make_application(outbox)

    def boom(*a, **k):
        raise RuntimeError("smtp down")
    monkeypatch.setattr("certify.services.notification_service.send_email",
                        boom)
    assert ceo.approve_application(boss, app_id)
    assert query("SELECT status FROM institutions WHERE institution_id=?",
                 (r["institution_id"],))[0]["status"] == "approved"


def test_note_length_limited(boss, outbox):
    app_id, _ = make_application(outbox)
    with pytest.raises(ValueError):
        ceo.reject_application(boss, app_id, "x" * 501)


# ------------------------------------------------ university status

def test_suspend_reactivate_remove_cycle(boss, university):
    assert ceo.set_university_status(boss, university, "suspend") == "suspended"
    with pytest.raises(ValueError):
        ceo.set_university_status(boss, university, "suspend")
    assert ceo.set_university_status(boss, university, "reactivate") == "approved"
    assert ceo.set_university_status(boss, university, "remove") == "removed"
    row = query("SELECT status, removed_at FROM institutions")[0]
    assert row["status"] == "removed" and row["removed_at"]
    with pytest.raises(ValueError):
        ceo.set_university_status(boss, university, "reactivate")
    for a in ("UNIVERSITY_SUSPENDED", "UNIVERSITY_REACTIVATED",
              "UNIVERSITY_REMOVED"):
        assert a in audit_actions()


def test_university_admin_cannot_change_university_status(university):
    admin = create_user("university_admin", "adm", university)
    with pytest.raises(PermissionError):
        ceo.set_university_status(admin, university, "suspend")
    with pytest.raises(PermissionError):
        ceo.set_accepts_registrations(admin, university, False)


def test_suspended_university_admin_is_blocked(boss, university):
    admin = create_user("university_admin", "adm", university)
    ceo.set_university_status(boss, university, "suspend")
    with pytest.raises(PermissionError):
        acc.list_students(admin)


def test_accepts_registrations_toggle(boss, university):
    ceo.set_accepts_registrations(boss, university, False)
    assert query("SELECT accepts_registrations FROM institutions")[0][
        "accepts_registrations"] == 0
    with pytest.raises(ValueError):
        ceo.set_accepts_registrations(boss, 9999, True)


def test_list_universities_counts(boss, university):
    create_user("university_admin", "adm", university)
    create_student_record(university, "S1", "A", "a@x.com")
    row = ceo.list_universities()[0]
    assert row["admin_count"] == 1 and row["student_count"] == 1


# ------------------------------------------------------- admin mgmt

def test_ceo_creates_admin_for_approved_university_only(boss, university):
    uid = acc.create_university_admin(
        boss, university, "newadmin", "n@u.edu", "New Admin",
        "LongPassword12", can_manage_admins=True)
    row = query("SELECT * FROM users WHERE user_id=?", (uid,))[0]
    assert row["role"] == "university_admin" and row["is_active"] == 1
    assert row["email_verified"] == 0 and row["can_manage_admins"] == 1
    assert "LongPassword12" not in row["password_hash"]
    pending = create_institution(number="P-1", status="pending")
    with pytest.raises(ValueError):
        acc.create_university_admin(boss, pending, "x1x", "x@u.edu", "X",
                                    "LongPassword12")


def test_create_admin_validation_and_duplicates(boss, university):
    with pytest.raises(ValueError):
        acc.create_university_admin(boss, university, "a", "n@u.edu", "N",
                                    "LongPassword12")
    with pytest.raises(ValueError):
        acc.create_university_admin(boss, university, "okname", "bad", "N",
                                    "LongPassword12")
    with pytest.raises(ValueError):
        acc.create_university_admin(boss, university, "okname", "n@u.edu",
                                    "N", "short")
    acc.create_university_admin(boss, university, "okname", "n@u.edu", "N",
                                "LongPassword12")
    with pytest.raises(ValueError):
        acc.create_university_admin(boss, university, "okname", "m@u.edu",
                                    "N", "LongPassword12")


def test_admin_without_permission_cannot_manage_colleagues(boss, university):
    a1 = create_user("university_admin", "a1", university)
    a2 = create_user("university_admin", "a2", university)
    with pytest.raises(PermissionError):
        acc.create_university_admin(a1, university, "a3x", "a3@u.edu", "A3",
                                    "LongPassword12")
    with pytest.raises(acc.NotFound):
        acc.set_admin_status(a1, a2, "deactivate")


def test_permitted_admin_manages_same_university_only(boss, university):
    other = create_institution(number="OTHER-1")
    a1 = create_user("university_admin", "a1", university,
                     can_manage_admins=1)
    a2 = create_user("university_admin", "a2", university)
    b1 = create_user("university_admin", "b1", other)

    acc.set_admin_status(a1, a2, "deactivate")
    assert query("SELECT is_active FROM users WHERE user_id=?", (a2,))[0][
        "is_active"] == 0
    acc.set_admin_status(a1, a2, "reactivate")

    with pytest.raises(acc.NotFound):
        acc.set_admin_status(a1, b1, "deactivate")        # other university
    with pytest.raises(PermissionError):
        acc.set_admin_status(a1, a1, "deactivate")        # self
    with pytest.raises(PermissionError):
        acc.create_university_admin(a1, other, "zz9", "z@u.edu", "Z",
                                    "LongPassword12")      # other university

    uid = acc.create_university_admin(
        a1, university, "colleague", "c@u.edu", "Col", "LongPassword12",
        can_manage_admins=True)
    # an admin can never hand out the permission
    assert query("SELECT can_manage_admins FROM users WHERE user_id=?",
                 (uid,))[0]["can_manage_admins"] == 0


def test_admin_cannot_target_non_admin_users(boss, university):
    a1 = create_user("university_admin", "a1", university,
                     can_manage_admins=1)
    stu = create_user("student", "stu", university)
    with pytest.raises(acc.NotFound):
        acc.set_admin_status(a1, stu, "remove")
    with pytest.raises(acc.NotFound):
        acc.set_admin_status(boss, boss, "remove")


def test_admin_remove_is_soft_and_final(boss, university):
    a = create_user("university_admin", "a1", university)
    acc.set_admin_status(boss, a, "remove")
    row = query("SELECT is_active, removed_at FROM users WHERE user_id=?",
                (a,))[0]
    assert row["is_active"] == 0 and row["removed_at"]
    with pytest.raises(ValueError):
        acc.set_admin_status(boss, a, "reactivate")
    assert "ADMIN_REMOVED" in audit_actions()


def test_only_ceo_grants_permission(boss, university):
    a1 = create_user("university_admin", "a1", university,
                     can_manage_admins=1)
    a2 = create_user("university_admin", "a2", university)
    with pytest.raises(PermissionError):
        acc.set_can_manage_admins(a1, a2, True)
    acc.set_can_manage_admins(boss, a2, True)
    assert query("SELECT can_manage_admins FROM users WHERE user_id=?",
                 (a2,))[0]["can_manage_admins"] == 1
    acc.set_can_manage_admins(boss, a2, False)
    stu = create_user("student", "s", university)
    with pytest.raises(acc.NotFound):
        acc.set_can_manage_admins(boss, stu, True)


# --------------------------------------------------- student mgmt

def _student(university, number="S1"):
    uid = create_user("student", f"u{number}", university)
    sid = create_student_record(university, number, "Stu " + number,
                                f"{number}@x.com", user_id=uid)
    return sid, uid


def test_ceo_manages_students_of_any_university(boss, university):
    other = create_institution(number="O-2")
    for uni in (university, other):
        sid, uid = _student(uni, f"S{uni}")
        acc.set_student_status(boss, sid, "deactivate")
        assert query("SELECT is_active FROM users WHERE user_id=?",
                     (uid,))[0]["is_active"] == 0
        acc.set_student_status(boss, sid, "reactivate")
        assert query("SELECT is_active FROM users WHERE user_id=?",
                     (uid,))[0]["is_active"] == 1
        acc.set_student_status(boss, sid, "remove")
        row = query("SELECT status, removed_at FROM students WHERE student_id=?",
                    (sid,))[0]
        assert row["status"] == "removed" and row["removed_at"]
        with pytest.raises(ValueError):
            acc.set_student_status(boss, sid, "reactivate")


def test_university_admin_scope_is_own_students_only(university):
    other = create_institution(number="O-3")
    admin = create_user("university_admin", "adm", university)
    mine, _ = _student(university, "M1")
    theirs, their_user = _student(other, "T1")
    acc.set_student_status(admin, mine, "deactivate")
    with pytest.raises(acc.NotFound):
        acc.set_student_status(admin, theirs, "remove")
    assert query("SELECT status FROM students WHERE student_id=?",
                 (theirs,))[0]["status"] == "active"
    assert {s["student_id"] for s in acc.list_students(admin)} == {mine}
    # a forged institution filter is ignored for admins
    assert {s["student_id"] for s in
            acc.list_students(admin, institution_id=other)} == {mine}


def test_students_cannot_manage_anyone(university):
    sid, uid = _student(university)
    other, _ = _student(university, "S2")
    with pytest.raises(PermissionError):
        acc.set_student_status(uid, other, "remove")
    with pytest.raises(PermissionError):
        acc.list_students(uid)


def test_roster_row_without_account_can_be_deactivated(boss, university):
    sid = create_student_record(university, "N1", "No Account", "n@x.com")
    acc.set_student_status(boss, sid, "deactivate")
    assert query("SELECT status FROM students WHERE student_id=?",
                 (sid,))[0]["status"] == "inactive"
    assert "STUDENT_INACTIVE" in audit_actions()


def test_unknown_action_rejected(boss, university):
    sid, _ = _student(university)
    with pytest.raises(ValueError):
        acc.set_student_status(boss, sid, "delete")


def test_audit_rows_carry_university(boss, university):
    sid, _ = _student(university)
    acc.set_student_status(boss, sid, "deactivate")
    row = query("SELECT institution_id FROM audit_logs "
                "WHERE action='STUDENT_INACTIVE'")[0]
    assert row["institution_id"] == university
