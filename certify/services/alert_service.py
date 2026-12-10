from certify.database.connection import get_connection


def get_fraud_alerts(status=None):
    """Retrieve fraud alerts, optionally filtered by status."""

    connection = get_connection()

    try:
        if status is not None:
            allowed_statuses = ("open", "reviewed", "resolved")

            if status not in allowed_statuses:
                raise ValueError("Invalid alert status.")

            records = connection.execute(
                """
                SELECT alert_id, certificate_id, user_id,
                       alert_type, description, status, created_at
                FROM fraud_alerts
                WHERE status = ?
                ORDER BY created_at DESC
                """,
                (status,)
            ).fetchall()
        else:
            records = connection.execute(
                """
                SELECT alert_id, certificate_id, user_id,
                       alert_type, description, status, created_at
                FROM fraud_alerts
                ORDER BY created_at DESC
                """
            ).fetchall()

        return [dict(record) for record in records]

    finally:
        connection.close()


def update_alert_status(alert_id, new_status, reviewer_id):
    """Allow an active administrator to update an alert."""

    allowed_statuses = ("reviewed", "resolved")

    if new_status not in allowed_statuses:
        raise ValueError("Invalid alert status.")

    connection = get_connection()

    try:
        reviewer = connection.execute(
            """
            SELECT role, is_active
            FROM users
            WHERE user_id = ?
            """,
            (reviewer_id,)
        ).fetchone()

        if not reviewer or reviewer["role"] != "admin" or not reviewer["is_active"]:
            raise PermissionError("Only an active administrator can review alerts.")

        alert = connection.execute(
            "SELECT alert_id FROM fraud_alerts WHERE alert_id = ?",
            (alert_id,)
        ).fetchone()

        if not alert:
            raise ValueError("Alert not found.")

        connection.execute(
            "UPDATE fraud_alerts SET status = ? WHERE alert_id = ?",
            (new_status, alert_id)
        )

        connection.execute(
            """
            INSERT INTO audit_logs (user_id, action, details)
            VALUES (?, ?, ?)
            """,
            (
                reviewer_id,
                "FRAUD_ALERT_UPDATED",
                f"Alert ID: {alert_id}; New status: {new_status}"
            )
        )

        connection.commit()
        return True

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()
