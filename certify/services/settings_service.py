from certify.database.connection import get_connection


# key: (default, minimum, maximum)
SETTINGS = {
    "login_max_failures": (5, 3, 20),
    "login_lockout_minutes": (15, 1, 1440),
    "session_idle_minutes": (30, 5, 480),
    "university_registration_open": (1, 0, 1),
}

SETTING_LABELS = {
    "login_max_failures": "Failed sign-ins before lockout",
    "login_lockout_minutes": "Lockout window (minutes)",
    "session_idle_minutes": "Idle session timeout (minutes)",
    "university_registration_open": "Accept new university applications (1 = yes, 0 = no)",
}


def get_setting(key):
    """Return a platform setting as an integer, falling back to its default."""

    default, minimum, maximum = SETTINGS[key]

    try:
        connection = get_connection()

        try:
            row = connection.execute(
                "SELECT setting_value FROM platform_settings"
                " WHERE setting_key = ?",
                (key,)
            ).fetchone()
        finally:
            connection.close()

        if row is None:
            return default

        value = int(row["setting_value"])
        return value if minimum <= value <= maximum else default

    except Exception:
        return default


def get_all_settings():
    return {key: get_setting(key) for key in SETTINGS}


def update_setting(actor_id, key, value):
    """Change a setting. Only an active CEO may do this."""

    if key not in SETTINGS:
        raise ValueError("Unknown setting.")

    try:
        value = int(str(value).strip())
    except ValueError:
        raise ValueError("The value must be a whole number.") from None

    _, minimum, maximum = SETTINGS[key]

    if not minimum <= value <= maximum:
        raise ValueError(f"The value must be between {minimum} and {maximum}.")

    connection = get_connection()

    try:
        actor = connection.execute(
            "SELECT role, is_active FROM users WHERE user_id = ?",
            (actor_id,)
        ).fetchone()

        if not actor or actor["role"] != "ceo" or not actor["is_active"]:
            raise PermissionError("Only the CEO can change platform settings.")

        connection.execute(
            """
            INSERT INTO platform_settings (setting_key, setting_value, updated_by)
            VALUES (?, ?, ?)
            ON CONFLICT(setting_key) DO UPDATE SET
                setting_value = excluded.setting_value,
                updated_by = excluded.updated_by,
                updated_at = CURRENT_TIMESTAMP
            """,
            (key, str(value), actor_id)
        )
        connection.execute(
            "INSERT INTO audit_logs (user_id, action, details) VALUES (?, ?, ?)",
            (actor_id, "SETTING_CHANGED", f"{key} = {value}")
        )
        connection.commit()
        return value

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()
