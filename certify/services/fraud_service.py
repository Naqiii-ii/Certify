from certify.database.connection import get_connection


def analyze_certificate(certificate_id):
    """Analyze a certificate using predefined security rules."""

    connection = get_connection()

    try:
        record = connection.execute(
            """
            SELECT c.certificate_id, c.status,
                   i.status AS institution_status,
                   u.is_active AS issuer_active,
                   k.key_status
            FROM certificates c
            JOIN institutions i ON c.institution_id = i.institution_id
            JOIN users u ON c.issuer_id = u.user_id
            JOIN issuer_keys k ON c.key_id = k.key_id
            WHERE c.certificate_id = ?
            """,
            (certificate_id,)
        ).fetchone()

        if record is None:
            return {
                "certificate_id": certificate_id,
                "risk_level": "High",
                "alerts": ["Certificate does not exist in the database."]
            }

        alerts = []

        if record["status"] == "revoked":
            alerts.append("Certificate has been revoked.")

        if record["institution_status"] != "approved":
            alerts.append("Issuing institution is not approved.")

        if not record["issuer_active"]:
            alerts.append("Certificate issuer is inactive.")

        if record["key_status"] != "active":
            alerts.append("Issuer's digital key is not active.")

        risk_level = "High" if alerts else "Low"

        for alert in alerts:
            connection.execute(
                """
                INSERT INTO fraud_alerts
                (certificate_id, alert_type, description)
                VALUES (?, ?, ?)
                """,
                (
                    certificate_id,
                    "CERTIFICATE_SECURITY_RULE",
                    alert
                )
            )

        connection.commit()

        return {
            "certificate_id": certificate_id,
            "risk_level": risk_level,
            "alerts": alerts
        }

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()
