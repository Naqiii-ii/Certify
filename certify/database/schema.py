from certify.database.connection import get_connection


def create_tables():
    """Create all CERTIFY database tables."""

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
                FOREIGN KEY (issuer_id)
                    REFERENCES users(user_id)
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
                FOREIGN KEY (institution_id)
                    REFERENCES institutions(institution_id),
                FOREIGN KEY (issuer_id)
                    REFERENCES users(user_id),
                FOREIGN KEY (key_id)
                    REFERENCES issuer_keys(key_id)
            );

            CREATE TABLE IF NOT EXISTS audit_logs (
                log_id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER,
                action TEXT NOT NULL,
                details TEXT,
                timestamp TEXT DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (user_id)
                    REFERENCES users(user_id)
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
                FOREIGN KEY (user_id)
                    REFERENCES users(user_id)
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

        connection.commit()

    finally:
        connection.close()


if __name__ == "__main__":
    create_tables()
    print("CERTIFY database tables created successfully!")
