from certify.database.connection import get_connection


def create_baseline_tables():
    """Create the original (version 1) schema; safe to repeat."""

    connection = get_connection()

    try:
        connection.executescript("""
            CREATE TABLE IF NOT EXISTS institutions (
                institution_id INTEGER PRIMARY KEY AUTOINCREMENT,
                institution_name TEXT NOT NULL,
                registration_number TEXT UNIQUE NOT NULL,
                status TEXT NOT NULL DEFAULT 'pending'
                    CHECK(status IN ('pending', 'approved', 'suspended')),
                created_at TEXT DEFAULT CURRENT_TIMESTAMP
            );

            CREATE TABLE IF NOT EXISTS users (
                user_id INTEGER PRIMARY KEY AUTOINCREMENT,
                institution_id INTEGER,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL
                    CHECK(role IN ('admin', 'issuer', 'verifier')),
                otp_secret_enc BLOB,
                email TEXT,
                email_verified INTEGER NOT NULL DEFAULT 0
                    CHECK(email_verified IN (0, 1)),
                is_active INTEGER NOT NULL DEFAULT 1,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (institution_id)
                    REFERENCES institutions(institution_id)
            );

            CREATE TABLE IF NOT EXISTS issuer_keys (
                key_id INTEGER PRIMARY KEY AUTOINCREMENT,
                issuer_id INTEGER NOT NULL,
                public_key TEXT NOT NULL,
                key_status TEXT NOT NULL DEFAULT 'active'
                    CHECK(key_status IN ('active', 'revoked')),
                created_at TEXT DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (issuer_id) REFERENCES users(user_id)
            );

            CREATE TABLE IF NOT EXISTS certificates (
                certificate_id TEXT PRIMARY KEY,
                institution_id INTEGER NOT NULL,
                issuer_id INTEGER NOT NULL,
                key_id INTEGER NOT NULL,
                encrypted_data BLOB NOT NULL,
                nonce BLOB NOT NULL,
                certificate_hash TEXT NOT NULL,
                digital_signature BLOB NOT NULL,
                status TEXT NOT NULL DEFAULT 'active'
                    CHECK(status IN ('active', 'revoked')),
                issued_at TEXT DEFAULT CURRENT_TIMESTAMP,
                revoked_at TEXT,
                revocation_reason TEXT,
                FOREIGN KEY (institution_id) REFERENCES institutions(institution_id),
                FOREIGN KEY (issuer_id) REFERENCES users(user_id),
                FOREIGN KEY (key_id) REFERENCES issuer_keys(key_id)
            );

            CREATE TABLE IF NOT EXISTS audit_logs (
                log_id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER,
                action TEXT NOT NULL,
                details TEXT,
                timestamp TEXT DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (user_id) REFERENCES users(user_id)
                    ON DELETE SET NULL
            );

            CREATE TABLE IF NOT EXISTS merkle_records (
                record_id INTEGER PRIMARY KEY AUTOINCREMENT,
                certificate_id TEXT NOT NULL UNIQUE,
                leaf_hash TEXT NOT NULL,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (certificate_id)
                    REFERENCES certificates(certificate_id)
            );

            CREATE TABLE IF NOT EXISTS merkle_checkpoints (
                checkpoint_id INTEGER PRIMARY KEY AUTOINCREMENT,
                root_hash TEXT NOT NULL,
                record_count INTEGER NOT NULL,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP
            );

            CREATE TABLE IF NOT EXISTS fraud_alerts (
                alert_id INTEGER PRIMARY KEY AUTOINCREMENT,
                certificate_id TEXT,
                user_id INTEGER,
                alert_type TEXT NOT NULL,
                description TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'open'
                    CHECK(status IN ('open', 'reviewed', 'resolved')),
                created_at TEXT DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (certificate_id)
                    REFERENCES certificates(certificate_id),
                FOREIGN KEY (user_id) REFERENCES users(user_id)
            );

            CREATE INDEX IF NOT EXISTS idx_users_institution
                ON users(institution_id);

            CREATE INDEX IF NOT EXISTS idx_certificates_issuer
                ON certificates(issuer_id);

            CREATE INDEX IF NOT EXISTS idx_certificates_status
                ON certificates(status);

            CREATE INDEX IF NOT EXISTS idx_audit_user
                ON audit_logs(user_id);
        """)

        # Migrate existing users table without deleting existing data.
        columns = {
            row["name"]
            for row in connection.execute(
                "PRAGMA table_info(users)"
            ).fetchall()
        }

        if "email" not in columns:
            connection.execute(
                "ALTER TABLE users ADD COLUMN email TEXT"
            )

        if "email_verified" not in columns:
            connection.execute("""
                ALTER TABLE users
                ADD COLUMN email_verified INTEGER NOT NULL DEFAULT 0
            """)

        # Store only hashed OTPs, never the original OTP.
        connection.execute("""
            CREATE TABLE IF NOT EXISTS email_otps (
                otp_id INTEGER PRIMARY KEY AUTOINCREMENT,
                challenge_id TEXT NOT NULL UNIQUE,
                user_id INTEGER NOT NULL,
                otp_hash TEXT NOT NULL,
                purpose TEXT NOT NULL
                    CHECK(purpose IN ('registration', 'login')),
                expires_at INTEGER NOT NULL,
                attempts INTEGER NOT NULL DEFAULT 0,
                consumed_at INTEGER,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (user_id)
                    REFERENCES users(user_id) ON DELETE CASCADE
            )
        """)

        connection.execute("""
            CREATE UNIQUE INDEX IF NOT EXISTS idx_users_email_unique
            ON users(email COLLATE NOCASE)
            WHERE email IS NOT NULL
        """)

        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_email_otps_user_purpose
            ON email_otps(user_id, purpose)
        """)

        # Central student records, always scoped to one institution.
        connection.execute("""
            CREATE TABLE IF NOT EXISTS students (
                student_id INTEGER PRIMARY KEY AUTOINCREMENT,
                institution_id INTEGER NOT NULL,
                student_number TEXT NOT NULL,
                full_name TEXT NOT NULL,
                email TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'active'
                    CHECK(status IN ('active', 'inactive')),
                created_at TEXT DEFAULT CURRENT_TIMESTAMP,
                UNIQUE (institution_id, student_number),
                UNIQUE (student_id, institution_id),
                FOREIGN KEY (institution_id)
                    REFERENCES institutions(institution_id)
            )
        """)

        connection.execute("""
            CREATE UNIQUE INDEX IF NOT EXISTS idx_students_institution_email
            ON students(institution_id, email COLLATE NOCASE)
        """)

        # A user's verified university association. Written only by the
        # server after a matching student record has been found.
        connection.execute("""
            CREATE TABLE IF NOT EXISTS user_affiliations (
                user_id INTEGER PRIMARY KEY,
                institution_id INTEGER NOT NULL,
                student_id INTEGER NOT NULL UNIQUE,
                verified_at TEXT DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (user_id)
                    REFERENCES users(user_id) ON DELETE CASCADE,
                FOREIGN KEY (student_id, institution_id)
                    REFERENCES students(student_id, institution_id)
            )
        """)

        connection.commit()
        print("CERTIFY database schema and email OTP migration completed!")

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


def create_tables():
    """Bring the database to the latest schema (create or migrate)."""

    from certify.database.migrations import run_migrations, _tables, _open
    from certify.database.migrations import _db_path

    connection = _open(_db_path())

    try:
        managed = "schema_migrations" in _tables(connection)
    finally:
        connection.close()

    if not managed:
        # Fresh database, or one created before migrations existed.
        create_baseline_tables()

    run_migrations()
    return True


if __name__ == "__main__":
    create_tables()
