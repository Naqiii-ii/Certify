import sqlite3

import pytest

import certify.database.connection as db_connection
import certify.database.migrations as migrations
from certify.database.migrations import (
    MigrationError,
    backup_database,
    ensure_schema_current,
    restore_backup,
    run_migrations,
    schema_is_current,
)
from certify.database.schema import create_baseline_tables, create_tables


@pytest.fixture
def legacy_db(tmp_path, monkeypatch):
    """A populated database in the ORIGINAL (pre-migration) schema."""
    path = tmp_path / "legacy.db"
    monkeypatch.setattr(db_connection, "DATABASE_PATH", path)
    create_baseline_tables()

    con = sqlite3.connect(path)
    con.executescript("""
        INSERT INTO institutions (institution_id, institution_name, registration_number, status)
        VALUES (1, 'Uni A', 'A-1', 'approved'),
               (2, 'Uni B', 'B-1', 'pending');

        INSERT INTO users (user_id, institution_id, username, password_hash, role, email, email_verified, is_active)
        VALUES (1, NULL, 'oldadmin',  'hash-admin',  'admin',    'admin@x.com',  1, 1),
               (2, 1,    'issuer_ok', 'hash-issuer', 'issuer',   'i@x.com',      1, 1),
               (3, 2,    'issuer_pending', 'h3',     'issuer',   'i3@x.com',     1, 1),
               (4, 1,    'issuer_off','h4',          'issuer',   'i4@x.com',     1, 0),
               (5, 1,    'ver_affil', 'hash-ver',    'verifier', 'v@x.com',      1, 1),
               (6, 1,    'ver_plain', 'h6',          'verifier', 'v6@x.com',     1, 1),
               (7, 1,    'issuer_noemail', 'h7',     'issuer',   NULL,           0, 1);

        INSERT INTO students (student_id, institution_id, student_number, full_name, email, status)
        VALUES (1, 1, 'S-1', 'Verified Student', 'v@x.com', 'active'),
               (2, 1, 'S-2', 'Other Student',    'o@x.com', 'active');

        INSERT INTO user_affiliations (user_id, institution_id, student_id)
        VALUES (5, 1, 1);

        INSERT INTO issuer_keys (key_id, issuer_id, public_key, key_status)
        VALUES (1, 2, 'PUBKEY', 'active');

        INSERT INTO certificates (certificate_id, institution_id, issuer_id, key_id,
            encrypted_data, nonce, certificate_hash, digital_signature)
        VALUES ('AB1234', 1, 2, 1, x'0102', x'0304', 'deadbeef', x'0506');

        INSERT INTO audit_logs (user_id, action, details)
        VALUES (2, 'CERTIFICATE_ISSUED', 'Certificate ID: AB1234'),
               (NULL, 'CERTIFICATE_VERIFIED', 'Certificate ID: AB1234');
    """)
    con.commit()
    con.close()
    return path


def rows(path, sql, params=()):
    con = sqlite3.connect(path)
    con.row_factory = sqlite3.Row
    try:
        return [dict(r) for r in con.execute(sql, params)]
    finally:
        con.close()


def counts(path):
    con = sqlite3.connect(path)
    try:
        names = [r[0] for r in con.execute(
            "SELECT name FROM sqlite_master WHERE type='table'"
            " AND name NOT LIKE 'sqlite_%'")]
        return {n: con.execute(f'SELECT COUNT(*) FROM "{n}"').fetchone()[0]
                for n in names}
    finally:
        con.close()


# ---------- fresh databases ----------

def test_fresh_database_is_created_at_latest_version(tmp_path, monkeypatch):
    path = tmp_path / "fresh.db"
    monkeypatch.setattr(db_connection, "DATABASE_PATH", path)

    create_tables()

    assert schema_is_current(path)
    versions = [r["version"] for r in rows(path, "SELECT version FROM schema_migrations")]
    assert versions == [1, 2]
    assert not (tmp_path / "backups").exists()      # nothing to protect
    assert rows(path, "PRAGMA foreign_key_check") == []


def test_create_tables_is_repeatable(tmp_path, monkeypatch):
    monkeypatch.setattr(db_connection, "DATABASE_PATH", tmp_path / "x.db")
    create_tables()
    create_tables()
    create_tables()

    assert len(rows(tmp_path / "x.db", "SELECT * FROM schema_migrations")) == 2


def test_new_schema_rejects_legacy_roles(tmp_path, monkeypatch):
    monkeypatch.setattr(db_connection, "DATABASE_PATH", tmp_path / "x.db")
    create_tables()
    con = db_connection.get_connection()

    for role in ("admin", "issuer", "verifier", "super_admin"):
        with pytest.raises(sqlite3.IntegrityError):
            con.execute(
                "INSERT INTO users (username, password_hash, role)"
                " VALUES ('u', 'h', ?)", (role,))
    con.close()


def test_ceo_cannot_belong_to_a_university_and_flags_are_role_bound(
        tmp_path, monkeypatch):
    monkeypatch.setattr(db_connection, "DATABASE_PATH", tmp_path / "x.db")
    create_tables()
    con = db_connection.get_connection()
    con.execute("INSERT INTO institutions (institution_name, registration_number,"
                " status) VALUES ('U', 'R', 'approved')")

    with pytest.raises(sqlite3.IntegrityError):   # CEO tied to a university
        con.execute("INSERT INTO users (institution_id, username, password_hash,"
                    " role) VALUES (1, 'c', 'h', 'ceo')")
    with pytest.raises(sqlite3.IntegrityError):   # students cannot manage admins
        con.execute("INSERT INTO users (institution_id, username, password_hash,"
                    " role, can_manage_admins) VALUES (1, 's', 'h', 'student', 1)")
    with pytest.raises(sqlite3.IntegrityError):   # active user without university
        con.execute("INSERT INTO users (username, password_hash, role)"
                    " VALUES ('x', 'h', 'student')")
    con.close()


# ---------- migrating an existing populated database ----------

def test_migration_maps_accounts_from_evidence_not_blindly(legacy_db):
    create_tables()

    users = {r["username"]: r for r in rows(legacy_db, "SELECT * FROM users")}

    # Legacy admin: kept, but INACTIVE and without a university.
    assert users["oldadmin"]["role"] == "ceo"
    assert users["oldadmin"]["is_active"] == 0
    assert users["oldadmin"]["institution_id"] is None

    # Issuers: active only with an approved university.
    assert users["issuer_ok"]["role"] == "university_admin"
    assert users["issuer_ok"]["is_active"] == 1
    assert users["issuer_pending"]["is_active"] == 0
    assert users["issuer_off"]["is_active"] == 0

    # Verifiers: active only with a verified roster affiliation.
    assert users["ver_affil"]["role"] == "student"
    assert users["ver_affil"]["is_active"] == 1
    assert users["ver_plain"]["role"] == "student"
    assert users["ver_plain"]["is_active"] == 0


def test_migration_preserves_credentials_and_identity(legacy_db):
    create_tables()

    users = {r["username"]: r for r in rows(legacy_db, "SELECT * FROM users")}

    assert users["oldadmin"]["password_hash"] == "hash-admin"
    assert users["issuer_ok"]["password_hash"] == "hash-issuer"
    assert users["ver_affil"]["email"] == "v@x.com"
    assert users["ver_affil"]["email_verified"] == 1
    assert users["ver_affil"]["user_id"] == 5


def test_migration_links_verified_affiliation_to_roster(legacy_db):
    create_tables()

    students = {r["student_number"]: r for r in rows(legacy_db, "SELECT * FROM students")}

    assert students["S-1"]["user_id"] == 5
    assert students["S-1"]["registration_status"] == "approved"
    assert students["S-2"]["user_id"] is None
    assert students["S-2"]["registration_status"] == "unclaimed"
    assert len(rows(legacy_db, "SELECT * FROM legacy_user_affiliations")) == 1


def test_migration_preserves_certificates_and_signatures_exactly(legacy_db):
    create_tables()

    cert = rows(legacy_db, "SELECT * FROM certificates")[0]

    assert cert["certificate_id"] == "AB1234"
    assert cert["certificate_hash"] == "deadbeef"
    assert cert["digital_signature"] == b"\x05\x06"
    assert cert["encrypted_data"] == b"\x01\x02"
    assert cert["nonce"] == b"\x03\x04"
    assert cert["format_version"] == 1
    assert cert["student_id"] is None


def test_migration_gives_keys_to_the_university_and_scopes_audit(legacy_db):
    create_tables()

    key = rows(legacy_db, "SELECT * FROM issuer_keys")[0]
    assert key["institution_id"] == 1
    assert key["key_status"] == "active"

    audit = {r["action"]: r for r in rows(legacy_db, "SELECT * FROM audit_logs")}
    assert audit["CERTIFICATE_ISSUED"]["institution_id"] == 1
    assert audit["CERTIFICATE_VERIFIED"]["institution_id"] is None


def test_migration_writes_a_review_report(legacy_db):
    create_tables()

    review = {r["user_id"]: r for r in rows(legacy_db, "SELECT * FROM migration_review")}

    assert len(review) == 7
    assert "create_ceo --promote oldadmin" in review[1]["note"]
    assert review[1]["legacy_role"] == "admin" and review[1]["is_active_after"] == 0
    assert "Deactivated" in review[3]["note"]
    assert "WARNING" in review[7]["note"]          # no verified email


def test_migration_takes_a_verified_backup_first(legacy_db):
    before = counts(legacy_db)

    create_tables()

    backups = list((legacy_db.parent / "backups").glob("*.db"))
    assert len(backups) == 1
    assert counts(backups[0]) == before
    # The backup still has the ORIGINAL schema and roles.
    assert {r["role"] for r in rows(backups[0], "SELECT role FROM users")} == {
        "admin", "issuer", "verifier"}


def test_migration_is_idempotent(legacy_db):
    create_tables()
    after_first = counts(legacy_db)

    summary = run_migrations()

    assert summary["applied"] == []
    assert summary["backup"] is None
    assert counts(legacy_db) == after_first
    assert len(list((legacy_db.parent / "backups").glob("*.db"))) == 1


def test_foreign_keys_are_consistent_after_migration(legacy_db):
    create_tables()
    assert rows(legacy_db, "PRAGMA foreign_key_check") == []
    assert rows(legacy_db, "PRAGMA integrity_check")[0]["integrity_check"] == "ok"


# ---------- safety ----------

def test_failed_migration_rolls_back_completely(legacy_db, monkeypatch):
    create_baseline_tables()
    before_schema = rows(legacy_db, "SELECT name, sql FROM sqlite_master ORDER BY name")
    before_counts = counts(legacy_db)

    def explode(connection):
        connection.execute("CREATE TABLE half_done (x INTEGER)")
        connection.execute("DELETE FROM users")
        raise RuntimeError("simulated crash")

    monkeypatch.setattr(migrations, "MIGRATIONS", [(2, "boom", explode)])

    with pytest.raises(MigrationError) as error:
        run_migrations()

    assert "rolled back" in str(error.value)
    assert "Backup:" in str(error.value)
    assert not [r for r in rows(legacy_db, "SELECT name FROM sqlite_master")
                if r["name"] == "half_done"]
    assert counts(legacy_db) == {
        k: v for k, v in before_counts.items()} | {"schema_migrations": 1}
    assert [r for r in before_schema if r["name"] == "users"] == [
        r for r in rows(legacy_db, "SELECT name, sql FROM sqlite_master ORDER BY name")
        if r["name"] == "users"]


def test_failed_migration_can_be_retried_after_fixing(legacy_db, monkeypatch):
    real = list(migrations.MIGRATIONS)
    monkeypatch.setattr(migrations, "MIGRATIONS",
                        [(2, "boom", lambda c: (_ for _ in ()).throw(RuntimeError("x")))])
    with pytest.raises(MigrationError):
        run_migrations()

    monkeypatch.setattr(migrations, "MIGRATIONS", real)
    assert run_migrations()["applied"] == [2]


def test_backup_is_verified_and_restorable(legacy_db):
    backup = backup_database(legacy_db, "manual")
    original = counts(legacy_db)

    con = sqlite3.connect(legacy_db)
    con.execute("DELETE FROM users")
    con.commit()
    con.close()
    assert counts(legacy_db)["users"] == 0

    restore_backup(backup, legacy_db)

    assert counts(legacy_db) == original
    # The replaced file is kept as a safety copy.
    assert list(legacy_db.parent.glob("*.before-restore"))


def test_restore_rejects_missing_or_damaged_backup(legacy_db, tmp_path):
    with pytest.raises(MigrationError):
        restore_backup(tmp_path / "nope.db", legacy_db)

    broken = tmp_path / "broken.db"
    broken.write_bytes(b"this is not a database" * 50)
    with pytest.raises(Exception):
        restore_backup(broken, legacy_db)


def test_startup_check_creates_missing_database(tmp_path, monkeypatch):
    monkeypatch.setattr(db_connection, "DATABASE_PATH", tmp_path / "new.db")
    ensure_schema_current()
    assert schema_is_current()


def test_startup_check_refuses_to_migrate_silently(legacy_db, monkeypatch):
    monkeypatch.delenv("CERTIFY_AUTO_MIGRATE", raising=False)

    with pytest.raises(MigrationError) as error:
        ensure_schema_current()

    assert "certify.scripts.migrate" in str(error.value)
    # Nothing was changed.
    assert {r["role"] for r in rows(legacy_db, "SELECT role FROM users")} >= {"admin"}


def test_startup_check_can_auto_migrate_when_opted_in(legacy_db, monkeypatch):
    monkeypatch.setenv("CERTIFY_AUTO_MIGRATE", "1")
    ensure_schema_current()
    assert schema_is_current()
    assert list((legacy_db.parent / "backups").glob("*.db"))
