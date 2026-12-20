import html

import pytest

from certify.services.university_application_service import (
    submit_university_application,
)
from tests.conftest import create_institution, create_student_record, create_user, db
from tests.test_ceo_and_accounts import make_application
from tests.test_university_applications import query

CEO_PAGES = ["/ceo", "/ceo/applications", "/ceo/universities", "/ceo/admins",
             "/ceo/students", "/ceo/certificates", "/ceo/audit",
             "/ceo/settings"]


@pytest.mark.parametrize("path", CEO_PAGES)
def test_ceo_pages_render(ceo_client, university, path):
    assert ceo_client.get(path).status_code == 200


@pytest.mark.parametrize("path", CEO_PAGES)
def test_other_roles_forbidden(university_admin_client, student_client,
                               public_client, path):
    assert university_admin_client.get(path).status_code == 403
    assert student_client.get(path).status_code == 403
    r = public_client.get(path)
    assert r.status_code == 302 and "/login" in r.headers["Location"]


def test_other_roles_cannot_post_ceo_actions(university_admin_client,
                                             student_client, outbox):
    app_id, r = make_application(outbox)
    for client in (university_admin_client, student_client):
        assert client.post(f"/ceo/applications/{app_id}/approve").status_code == 403
        assert client.post("/ceo/universities/1/remove").status_code == 403
        assert client.post("/ceo/settings", data={
            "key": "login_max_failures", "value": "99"}).status_code == 403
    assert query("SELECT status FROM institutions WHERE institution_id=?",
                 (r["institution_id"],))[0]["status"] == "pending"


def test_ceo_posts_require_csrf(ceo_client, outbox):
    app_id, _ = make_application(outbox)
    r = ceo_client.post(f"/ceo/applications/{app_id}/approve",
                        skip_csrf=True)
    assert r.status_code == 400


def test_approve_via_ui(ceo_client, outbox):
    app_id, r = make_application(outbox)
    page = ceo_client.get("/ceo/applications?status=pending")
    assert b"Uni 1" in page.data
    resp = ceo_client.post(f"/ceo/applications/{app_id}/approve",
                           data={"note": "welcome"}, follow_redirects=True)
    assert b"Application approved" in resp.data
    assert query("SELECT status FROM institutions WHERE institution_id=?",
                 (r["institution_id"],))[0]["status"] == "approved"


def test_reject_via_ui_shows_reason_to_applicant(ceo_client, outbox):
    app_id, _ = make_application(outbox)
    ceo_client.post(f"/ceo/applications/{app_id}/reject",
                    data={"note": "Not accredited"})
    assert "Not accredited" in outbox.notifications[-1]["body"]


def test_bad_decision_and_action_names_404(ceo_client, university):
    assert ceo_client.post("/ceo/applications/1/delete").status_code == 404
    assert ceo_client.post(f"/ceo/universities/{university}/drop").status_code == 404
    assert ceo_client.post("/ceo/admins/1/nuke").status_code == 404
    assert ceo_client.post("/ceo/students/1/nuke").status_code == 404


def test_university_lifecycle_via_ui(ceo_client, university):
    for action, status in (("suspend", "suspended"),
                           ("reactivate", "approved"),
                           ("remove", "removed")):
        ceo_client.post(f"/ceo/universities/{university}/{action}")
        assert query("SELECT status FROM institutions")[0]["status"] == status


def test_invalid_transition_shows_message_not_error(ceo_client, university):
    r = ceo_client.post(f"/ceo/universities/{university}/reactivate",
                        follow_redirects=True)
    assert r.status_code == 200
    assert b"cannot be" in r.data


def test_create_university_and_admin_via_ui(ceo_client):
    ceo_client.post("/ceo/universities/create", data={
        "name": "Created U", "registration_number": "CU-1"})
    uni = query("SELECT institution_id, status FROM institutions")[0]
    assert uni["status"] == "approved"
    r = ceo_client.post("/ceo/admins/create", data={
        "institution_id": uni["institution_id"], "full_name": "Ada Admin",
        "username": "adaadmin", "email": "ada@cu.edu",
        "password": "LongPassword12", "can_manage_admins": "1"},
        follow_redirects=True)
    assert b"Administrator created" in r.data
    row = query("SELECT role, can_manage_admins FROM users "
                "WHERE username='adaadmin'")[0]
    assert row == {"role": "university_admin", "can_manage_admins": 1}


def test_admin_status_and_permission_via_ui(ceo_client, university):
    admin = create_user("university_admin", "adm", university)
    ceo_client.post(f"/ceo/admins/{admin}/permission", data={"allowed": "1"})
    assert query("SELECT can_manage_admins FROM users WHERE user_id=?",
                 (admin,))[0]["can_manage_admins"] == 1
    ceo_client.post(f"/ceo/admins/{admin}/deactivate")
    assert query("SELECT is_active FROM users WHERE user_id=?",
                 (admin,))[0]["is_active"] == 0
    ceo_client.post(f"/ceo/admins/{admin}/remove")
    assert query("SELECT removed_at FROM users WHERE user_id=?",
                 (admin,))[0]["removed_at"]


def test_student_actions_via_ui(ceo_client, university):
    sid = create_student_record(university, "S9", "Nine", "n@x.com")
    ceo_client.post(f"/ceo/students/{sid}/deactivate")
    assert query("SELECT status FROM students")[0]["status"] == "inactive"
    page = ceo_client.get("/ceo/students")
    assert b"Nine" in page.data


def test_filters_ignore_garbage(ceo_client, university):
    assert ceo_client.get("/ceo/students?institution_id=abc").status_code == 200
    assert ceo_client.get("/ceo/audit?page=-5&institution_id=x").status_code == 200
    assert ceo_client.get("/ceo/applications?status=' OR 1=1--").status_code == 200


def test_audit_page_shows_actions_and_escapes(ceo_client, university):
    ceo_client.post(f"/ceo/universities/{university}/suspend")
    page = html.unescape(ceo_client.get("/ceo/audit").data.decode())
    assert "UNIVERSITY_SUSPENDED" in page
    ceo_client.post("/ceo/universities/create", data={
        "name": "<script>alert(1)</script>", "registration_number": "XSS-1"})
    page = ceo_client.get("/ceo/audit").data.decode()
    assert "<script>alert(1)</script>" not in page


def test_settings_page_updates_and_validates(ceo_client):
    ceo_client.post("/ceo/settings", data={
        "key": "login_max_failures", "value": "7"})
    assert query("SELECT setting_value FROM platform_settings "
                 "WHERE setting_key='login_max_failures'")[0][
        "setting_value"] in (7, "7")
    r = ceo_client.post("/ceo/settings", data={
        "key": "login_max_failures", "value": "9999"}, follow_redirects=True)
    assert b"between" in r.data
    assert ceo_client.post("/ceo/settings", data={
        "key": "evil", "value": "1"}).status_code == 400


def test_revoke_certificate_via_ui_requires_existing(ceo_client):
    r = ceo_client.post("/ceo/certificates/NOPE/revoke",
                        data={"reason": "x"}, follow_redirects=True)
    assert r.status_code == 200 and b"revoked." not in r.data


def test_dashboard_redirects_ceo_to_ceo_home(ceo_client):
    r = ceo_client.get("/dashboard")
    assert r.status_code == 302 and r.headers["Location"].endswith("/ceo")


def test_deactivated_ceo_loses_access_immediately(ceo_client):
    db("UPDATE users SET is_active=0 WHERE user_id=?", (ceo_client.user_id,))
    assert ceo_client.get("/ceo").status_code in (302, 403)
