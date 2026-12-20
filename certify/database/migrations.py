"""Versioned, repeatable schema migrations with verified backups.

Every migration runs inside one transaction, so a failure leaves the
database exactly as it was. A verified backup is taken first whenever
an existing database is about to change.
"""

import shutil
import sqlite3
from datetime import datetime
from pathlib import Path

import certify.database.connection as connection_module


class MigrationError(RuntimeError):
    """A migration or backup could not be completed safely."""


# ---------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------

def _db_path(db_path=None):
    return Path(db_path or connection_module.DATABASE_PATH)


def _open(path):
    connection = sqlite3.connect(path, isolation_level=None)
    connection.row_factory = sqlite3.Row
    return connection


def _tables(connection):
    return {
        row["name"] for row in connection.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table'"
            " AND name NOT LIKE 'sqlite_%'"
        )
    }


def _row_counts(connection):
    return {
        name: connection.execute(f'SELECT COUNT(*) FROM "{name}"').fetchone()[0]
        for name in sorted(_tables(connection))
    }


def current_version(connection):
    if "schema_migrations" not in _tables(connection):
        return 0

    row = connection.execute(
        "SELECT MAX(version) AS v FROM schema_migrations"
    ).fetchone()

    return row["v"] or 0


# ---------------------------------------------------------------------
# backup
# ---------------------------------------------------------------------

def backup_database(db_path=None, label="manual"):
    """Copy the database and verify the copy. Returns the backup path."""

    source_path = _db_path(db_path)

    if not source_path.exists():
        raise MigrationError("Database file does not exist.")

    backup_dir = source_path.parent / "backups"
    backup_dir.mkdir(parents=True, exist_ok=True)

    stamp = datetime.now().strftime("%Y%m%d-%H%M%S-%f")
    target_path = backup_dir / f"{source_path.stem}-{label}-{stamp}.db"

    source = _open(source_path)
    target = sqlite3.connect(target_path)

    try:
        source.backup(target)
    finally:
        target.close()

    # Verify: the copy must be sound and hold the same data.
    copy = _open(target_path)

    try:
        if copy.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
            raise MigrationError("Backup failed the integrity check.")

        if _row_counts(copy) != _row_counts(source):
            raise MigrationError("Backup row counts do not match the source.")

    except Exception:
        target_path.unlink(missing_ok=True)
        raise

    finally:
        copy.close()
        source.close()

    return target_path


def restore_backup(backup_path, db_path=None):
    """Restore a backup, keeping the replaced database as a safety copy."""

    backup_path = Path(backup_path)
    destination = _db_path(db_path)

    if not backup_path.exists():
        raise MigrationError("Backup file not found.")

    check = _open(backup_path)

    try:
        if check.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
            raise MigrationError("The backup file is damaged.")
    finally:
        check.close()

    if destination.exists():
        safety = destination.with_name(
            destination.name + "." + datetime.now().strftime("%Y%m%d%H%M%S")
            + ".before-restore"
        )
        shutil.copy2(destination, safety)

    shutil.copy2(backup_path, destination)
    return destination


# ---------------------------------------------------------------------
# migration 2: CEO / university admin / student architecture
# ---------------------------------------------------------------------

_V2_NEW_TABLES = """
CREATE TABLE institutions_new (
    institution_id INTEGER PRIMARY KEY AUTOINCREMENT,
    institution_name TEXT NOT NULL,
    registration_number TEXT UNIQUE NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending'
        CHECK(status IN ('pending','approved','rejected','suspended','removed')),
    official_email TEXT,
    contact_phone TEXT,
    address TEXT,
    website TEXT,
    description TEXT,
    accepts_registrations INTEGER NOT NULL DEFAULT 1
        CHECK(accepts_registrations IN (0, 1)),
    reviewed_by INTEGER REFERENCES users(user_id),
    reviewed_at TEXT,
    review_note TEXT,
    removed_at TEXT,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE users_new (
    user_id INTEGER PRIMARY KEY AUTOINCREMENT,
    institution_id INTEGER REFERENCES institutions(institution_id),
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL
        CHECK(role IN ('ceo', 'university_admin', 'student')),
    otp_secret_enc BLOB,
    email TEXT,
    email_verified INTEGER NOT NULL DEFAULT 0
        CHECK(email_verified IN (0, 1)),
    is_active INTEGER NOT NULL DEFAULT 1,
    full_name TEXT,
    contact_phone TEXT,
    can_manage_admins INTEGER NOT NULL DEFAULT 0
        CHECK(can_manage_admins IN (0, 1)),
    removed_at TEXT,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP,
    CHECK(role = 'ceo' OR institution_id IS NOT NULL OR is_active = 0),
    CHECK(can_manage_admins = 0 OR role = 'university_admin'),
    CHECK(role != 'ceo' OR institution_id IS NULL)
);

CREATE TABLE students_new (
    student_id INTEGER PRIMARY KEY AUTOINCREMENT,
    institution_id INTEGER NOT NULL REFERENCES institutions(institution_id),
    student_number TEXT NOT NULL,
    full_name TEXT NOT NULL,
    email TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active'
        CHECK(status IN ('active', 'inactive', 'removed')),
    registration_status TEXT NOT NULL DEFAULT 'unclaimed'
        CHECK(registration_status IN
              ('unclaimed', 'pending', 'approved', 'rejected')),
    user_id INTEGER UNIQUE REFERENCES users(user_id),
    reviewed_by INTEGER REFERENCES users(user_id),
    reviewed_at TEXT,
    review_note TEXT,
    removed_at TEXT,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP,
    UNIQUE (institution_id, student_number),
    UNIQUE (student_id, institution_id)
);

CREATE TABLE migration_review (
    review_id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    legacy_role TEXT NOT NULL,
    new_role TEXT NOT NULL,
    is_active_after INTEGER NOT NULL,
    note TEXT NOT NULL,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE issuer_keys_new (
    key_id INTEGER PRIMARY KEY AUTOINCREMENT,
    issuer_id INTEGER NOT NULL REFERENCES users(user_id),
    institution_id INTEGER REFERENCES institutions(institution_id),
    public_key TEXT NOT NULL,
    key_status TEXT NOT NULL DEFAULT 'active'
        CHECK(key_status IN ('active', 'retired', 'revoked')),
    created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
"""

_V2_COPY = """
INSERT INTO institutions_new
    (institution_id, institution_name, registration_number, status, created_at)
SELECT institution_id, institution_name, registration_number, status, created_at
FROM institutions;

INSERT INTO users_new (
    user_id, institution_id, username, password_hash, role, otp_secret_enc,
    email, email_verified, is_active, created_at
)
SELECT
    u.user_id,
    CASE WHEN u.role = 'admin' THEN NULL ELSE u.institution_id END,
    u.username,
    u.password_hash,
    CASE u.role WHEN 'admin' THEN 'ceo'
                WHEN 'issuer' THEN 'university_admin'
                ELSE 'student' END,
    u.otp_secret_enc,
    u.email,
    u.email_verified,
    CASE
        WHEN u.role = 'admin' THEN 0
        WHEN u.role = 'issuer' THEN
            CASE WHEN u.is_active = 1 AND i.status = 'approved' THEN 1 ELSE 0 END
        ELSE
            CASE WHEN u.is_active = 1 AND ua.user_id IS NOT NULL THEN 1 ELSE 0 END
    END,
    u.created_at
FROM users u
LEFT JOIN institutions i ON i.institution_id = u.institution_id
LEFT JOIN user_affiliations ua ON ua.user_id = u.user_id;

INSERT INTO students_new (
    student_id, institution_id, student_number, full_name, email, status,
    registration_status, user_id, created_at
)
SELECT
    s.student_id, s.institution_id, s.student_number, s.full_name, s.email,
    s.status,
    CASE WHEN linked.user_id IS NOT NULL THEN 'approved' ELSE 'unclaimed' END,
    linked.user_id,
    s.created_at
FROM students s
LEFT JOIN (
    SELECT ua.user_id, ua.student_id
    FROM user_affiliations ua
    JOIN users u ON u.user_id = ua.user_id AND u.role = 'verifier'
) linked ON linked.student_id = s.student_id;

INSERT INTO issuer_keys_new
    (key_id, issuer_id, institution_id, public_key, key_status, created_at)
SELECT k.key_id, k.issuer_id, u.institution_id, k.public_key, k.key_status,
       k.created_at
FROM issuer_keys k
LEFT JOIN users u ON u.user_id = k.issuer_id;
"""

_V2_SUPPORT_TABLES = """
CREATE TABLE university_applications (
    application_id INTEGER PRIMARY KEY AUTOINCREMENT,
    institution_id INTEGER NOT NULL UNIQUE
        REFERENCES institutions(institution_id),
    user_id INTEGER NOT NULL UNIQUE REFERENCES users(user_id),
    representative_name TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'awaiting_verification'
        CHECK(status IN ('awaiting_verification','pending','approved','rejected')),
    submitted_at TEXT DEFAULT CURRENT_TIMESTAMP,
    reviewed_by INTEGER REFERENCES users(user_id),
    reviewed_at TEXT,
    review_note TEXT
);

CREATE TABLE verification_history (
    history_id INTEGER PRIMARY KEY AUTOINCREMENT,
    certificate_id TEXT,
    outcome TEXT NOT NULL,
    method TEXT NOT NULL CHECK(method IN ('id', 'qr', 'upload')),
    client_hash TEXT,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE platform_settings (
    setting_key TEXT PRIMARY KEY,
    setting_value TEXT NOT NULL,
    updated_by INTEGER REFERENCES users(user_id),
    updated_at TEXT DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE auth_attempts (
    attempt_id INTEGER PRIMARY KEY AUTOINCREMENT,
    scope TEXT NOT NULL,
    key TEXT NOT NULL,
    created_at INTEGER NOT NULL
);

CREATE INDEX idx_auth_attempts_lookup
    ON auth_attempts(scope, key, created_at);
CREATE INDEX idx_verification_history_cert
    ON verification_history(certificate_id);
CREATE INDEX idx_users_institution ON users(institution_id);
CREATE UNIQUE INDEX idx_users_email_unique
    ON users(email COLLATE NOCASE) WHERE email IS NOT NULL;
CREATE UNIQUE INDEX idx_students_institution_email
    ON students(institution_id, email COLLATE NOCASE);
CREATE INDEX idx_students_user ON students(user_id);

CREATE TRIGGER trg_issuer_keys_institution
AFTER INSERT ON issuer_keys
WHEN NEW.institution_id IS NULL
BEGIN
    UPDATE issuer_keys
    SET institution_id = (
        SELECT institution_id FROM users WHERE user_id = NEW.issuer_id
    )
    WHERE key_id = NEW.key_id;
END;

CREATE TRIGGER trg_audit_institution
AFTER INSERT ON audit_logs
WHEN NEW.institution_id IS NULL AND NEW.user_id IS NOT NULL
BEGIN
    UPDATE audit_logs
    SET institution_id = (
        SELECT institution_id FROM users WHERE user_id = NEW.user_id
    )
    WHERE log_id = NEW.log_id;
END;
"""

_V2_REVIEW = """
INSERT INTO migration_review
    (user_id, legacy_role, new_role, is_active_after, note)
SELECT
    o.user_id, o.role, n.role, n.is_active,
    CASE
        WHEN o.role = 'admin' THEN
            'Legacy administrator kept as an INACTIVE ceo record. It has no '
            || 'access until activated through: python -m certify.scripts.'
            || 'create_ceo --promote ' || o.username
        WHEN o.role = 'issuer' AND n.is_active = 1 THEN
            'Mapped to university_admin of its existing approved institution.'
        WHEN o.role = 'issuer' THEN
            'Deactivated: institution missing or not approved, or the '
            || 'account was already inactive.'
        WHEN n.is_active = 1 THEN
            'Mapped to an approved student from its verified roster '
            || 'affiliation.'
        ELSE
            'Deactivated: no verified roster affiliation (or already '
            || 'inactive). The person must register again.'
    END ||
    CASE WHEN n.is_active = 1 AND (o.email IS NULL OR o.email_verified = 0)
         THEN ' WARNING: no verified email, so login is blocked until the '
              || 'email is verified.'
         ELSE '' END
FROM users o
JOIN users_new n ON n.user_id = o.user_id;
"""

_DEFAULT_SETTINGS = (
    ("login_max_failures", "5"),
    ("login_lockout_minutes", "15"),
    ("session_idle_minutes", "30"),
    ("university_registration_open", "1"),
)


def _run_script(connection, script):
    """Run statements one by one inside the caller's transaction.

    executescript() would silently COMMIT first, which would break the
    all-or-nothing guarantee.
    """

    statement = ""

    for line in script.splitlines(keepends=True):
        statement += line

        if sqlite3.complete_statement(statement):
            if statement.strip():
                connection.execute(statement)
            statement = ""

    if statement.strip():
        connection.execute(statement)


def _migration_2(connection):
    """Roles, university lifecycle, student roster, support tables."""

    _run_script(connection, _V2_NEW_TABLES)
    _run_script(connection, _V2_COPY)
    _run_script(connection, _V2_REVIEW)

    # Replace the old tables. The old affiliations are kept (renamed)
    # for the audit trail; their meaning now lives in students.user_id.
    _run_script(connection, """
        ALTER TABLE user_affiliations RENAME TO legacy_user_affiliations;
        DROP TABLE students;
        DROP TABLE issuer_keys;
        DROP TABLE users;
        DROP TABLE institutions;
        ALTER TABLE institutions_new RENAME TO institutions;
        ALTER TABLE users_new RENAME TO users;
        ALTER TABLE students_new RENAME TO students;
        ALTER TABLE issuer_keys_new RENAME TO issuer_keys;
    """)

    _run_script(connection, """
        ALTER TABLE certificates
            ADD COLUMN student_id INTEGER REFERENCES students(student_id);
        ALTER TABLE certificates
            ADD COLUMN format_version INTEGER NOT NULL DEFAULT 1;
        ALTER TABLE audit_logs ADD COLUMN institution_id INTEGER;
        UPDATE audit_logs
        SET institution_id = (
            SELECT u.institution_id FROM users u
            WHERE u.user_id = audit_logs.user_id
        )
        WHERE user_id IS NOT NULL;
        CREATE INDEX IF NOT EXISTS idx_audit_institution
            ON audit_logs(institution_id);
        CREATE INDEX IF NOT EXISTS idx_certificates_institution
            ON certificates(institution_id);
        CREATE INDEX IF NOT EXISTS idx_certificates_student
            ON certificates(student_id);
    """)

    _run_script(connection, _V2_SUPPORT_TABLES)

    connection.executemany(
        "INSERT INTO platform_settings (setting_key, setting_value)"
        " VALUES (?, ?)",
        _DEFAULT_SETTINGS
    )


MIGRATIONS = [
    (2, "roles_universities_students", _migration_2),
]

LATEST_VERSION = MIGRATIONS[-1][0]


# ---------------------------------------------------------------------
# runner
# ---------------------------------------------------------------------

def pending_migrations(connection):
    version = current_version(connection)
    return [m for m in MIGRATIONS if m[0] > version]


def run_migrations(db_path=None, backup=True):
    """Apply all pending migrations. Returns a summary dictionary."""

    path = _db_path(db_path)
    connection = _open(path)
    summary = {"applied": [], "backup": None, "version": None}

    try:
        tables = _tables(connection)
        managed = "schema_migrations" in tables

        # An unmanaged database that already has users is the original
        # (version 1) schema; an empty one is brought up by the baseline.
        version = current_version(connection) if managed else (
            1 if "users" in tables else 0
        )
        pending = [m for m in MIGRATIONS if m[0] > version]

        has_data = "users" in tables and any(
            connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
            for table in ("users", "institutions", "certificates")
            if table in tables
        )

        # The backup is taken before anything is touched.
        if pending and has_data and backup:
            connection.close()
            summary["backup"] = backup_database(path, "pre-migration")
            connection = _open(path)

        if not managed:
            connection.execute("""
                CREATE TABLE IF NOT EXISTS schema_migrations (
                    version INTEGER PRIMARY KEY,
                    name TEXT NOT NULL,
                    applied_at TEXT DEFAULT CURRENT_TIMESTAMP
                )
            """)

            if "users" in tables:
                connection.execute(
                    "INSERT OR IGNORE INTO schema_migrations (version, name)"
                    " VALUES (1, 'baseline')"
                )

        for version, name, function in pending:
            connection.execute("PRAGMA foreign_keys = OFF")
            connection.execute("BEGIN IMMEDIATE")

            try:
                function(connection)

                problems = connection.execute(
                    "PRAGMA foreign_key_check"
                ).fetchall()

                if problems:
                    raise MigrationError(
                        f"Foreign key check failed after migration {version}."
                    )

                connection.execute(
                    "INSERT INTO schema_migrations (version, name)"
                    " VALUES (?, ?)",
                    (version, name)
                )
                connection.execute("COMMIT")

            except Exception as error:
                if connection.in_transaction:
                    connection.execute("ROLLBACK")
                hint = (
                    f" Backup: {summary['backup']}" if summary["backup"] else ""
                )
                raise MigrationError(
                    f"Migration {version} ({name}) failed and was rolled "
                    f"back; the database is unchanged.{hint} Cause: {error}"
                ) from error

            finally:
                connection.execute("PRAGMA foreign_keys = ON")

            summary["applied"].append(version)

        summary["version"] = current_version(connection)
        return summary

    finally:
        connection.close()


def schema_is_current(db_path=None):
    path = _db_path(db_path)

    if not path.exists():
        return False

    connection = _open(path)

    try:
        return current_version(connection) >= LATEST_VERSION
    finally:
        connection.close()


def ensure_schema_current(db_path=None):
    """Startup check used by run.py.

    Creates a brand-new database, but never migrates an existing one
    silently: that needs the explicit migrate command (which takes a
    verified backup) or CERTIFY_AUTO_MIGRATE=1.
    """

    import os

    path = _db_path(db_path)

    if not path.exists():
        from certify.database.schema import create_tables
        create_tables()
        return

    if schema_is_current(path):
        return

    if os.environ.get("CERTIFY_AUTO_MIGRATE") == "1":
        from certify.database.schema import create_tables
        create_tables()
        return

    raise MigrationError(
        "The database schema is out of date. Run "
        "'python -m certify.scripts.migrate' (a verified backup is taken "
        "first), then start the application again."
    )
