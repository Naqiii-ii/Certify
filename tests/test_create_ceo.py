import pytest
from werkzeug.security import check_password_hash

from certify.database.connection import get_connection
from certify.scripts import create_ceo as script
from certify.scripts.create_ceo import CeoSetupError, create_ceo, promote_ceo
from tests.conftest import create_user, db

GOOD = "CeoPassword2026"


def _user(user_id):
    c = get_connection()
    try:
        return dict(c.execute("SELECT * FROM users WHERE user_id=?",
                              (user_id,)).fetchone())
    finally:
        c.close()


def _audit_actions():
    c = get_connection()
    try:
        return [r["action"] for r in c.execute("SELECT action FROM audit_logs")]
    finally:
        c.close()


def test_creates_verified_active_ceo_without_university(app_db):
    uid = create_ceo("boss", "Boss@Example.com", GOOD, "Boss Person")
    u = _user(uid)
    assert u["role"] == "ceo" and u["institution_id"] is None
    assert u["is_active"] == 1 and u["email_verified"] == 1
    assert u["email"] == "boss@example.com"
    assert check_password_hash(u["password_hash"], GOOD)
    assert u["password_hash"] != GOOD
    assert "CEO_CREATED" in _audit_actions()


@pytest.mark.parametrize("password", [
    "Short1A", "alllowercase1234", "ALLUPPERCASE1234", "NoDigitsHereAtAll"])
def test_weak_passwords_rejected(app_db, password):
    with pytest.raises(CeoSetupError):
        create_ceo("boss", "boss@example.com", password, "Boss")


def test_invalid_inputs_rejected(app_db):
    with pytest.raises(CeoSetupError):
        create_ceo("ab", "boss@example.com", GOOD, "Boss")
    with pytest.raises(CeoSetupError):
        create_ceo("boss", "not-an-email", GOOD, "Boss")
    with pytest.raises(CeoSetupError):
        create_ceo("boss", "boss@example.com", GOOD, "  ")


def test_refuses_second_active_ceo(app_db):
    create_ceo("boss", "boss@example.com", GOOD, "Boss")
    with pytest.raises(CeoSetupError, match="already exists"):
        create_ceo("boss2", "boss2@example.com", GOOD, "Boss Two")


def test_duplicate_username_is_a_clean_error(app_db):
    create_user("student", "boss", institution_id=None, is_active=0)
    with pytest.raises(CeoSetupError, match="already in use"):
        create_ceo("boss", "other@example.com", GOOD, "Boss")


def _legacy_admin(active=0, email="old@example.com"):
    uid = create_user("ceo", "oldadmin", institution_id=None,
                      email=email, email_verified=0, is_active=active)
    db("INSERT INTO migration_review (user_id, legacy_role, new_role, "
       "is_active_after, note) VALUES (?, 'admin', 'ceo', 0, 'x')", (uid,))
    return uid


def test_promote_activates_migrated_admin(app_db):
    uid = _legacy_admin()
    assert promote_ceo("oldadmin") == uid
    u = _user(uid)
    assert u["is_active"] == 1 and u["email_verified"] == 1
    assert "CEO_PROMOTED" in _audit_actions()


def test_promote_rejects_unknown_and_non_migrated(app_db):
    _legacy_admin()
    with pytest.raises(CeoSetupError):
        promote_ceo("nobody")
    create_user("ceo", "handmade", institution_id=None, is_active=0)
    with pytest.raises(CeoSetupError):
        promote_ceo("handmade")  # not in migration_review as legacy admin


def test_promote_refused_when_active_ceo_exists(app_db):
    _legacy_admin()
    create_ceo("boss", "boss@example.com", GOOD, "Boss")
    with pytest.raises(CeoSetupError, match="already exists"):
        promote_ceo("oldadmin")


def test_promote_needs_an_email(app_db):
    _legacy_admin(email="")
    c = get_connection()
    c.execute("UPDATE users SET email = NULL WHERE username='oldadmin'")
    c.commit(); c.close()
    with pytest.raises(CeoSetupError, match="email"):
        promote_ceo("oldadmin")


def test_cli_never_prints_password_and_returns_codes(app_db, monkeypatch, capsys):
    answers = iter(["boss", "Boss Person", "boss@example.com"])
    monkeypatch.setattr("builtins.input", lambda _="": next(answers))
    pw = iter([GOOD, GOOD])
    monkeypatch.setattr(script.getpass, "getpass", lambda _="": next(pw))
    assert script.main([]) == 0
    out = capsys.readouterr()
    assert GOOD not in out.out + out.err

    # second run is refused with exit code 1
    answers = iter(["boss2", "B Two", "b2@example.com"])
    pw = iter([GOOD, GOOD])
    monkeypatch.setattr("builtins.input", lambda _="": next(answers))
    monkeypatch.setattr(script.getpass, "getpass", lambda _="": next(pw))
    assert script.main([]) == 1
    assert GOOD not in capsys.readouterr().err


def test_cli_password_mismatch(app_db, monkeypatch, capsys):
    answers = iter(["boss", "Boss", "boss@example.com"])
    monkeypatch.setattr("builtins.input", lambda _="": next(answers))
    pw = iter([GOOD, GOOD + "x"])
    monkeypatch.setattr(script.getpass, "getpass", lambda _="": next(pw))
    assert script.main([]) == 1
    assert "do not match" in capsys.readouterr().err
