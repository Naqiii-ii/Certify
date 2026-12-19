"""Plain notification emails (approval / rejection / status changes).

Uses the same CERTIFY_SMTP_* settings as email_service.send_otp_email.
A notification is best-effort: a delivery failure is logged and reported
through the return value, it never breaks the business action (for example a
university approval) that triggered it.
"""

import logging
import os
import smtplib
import ssl
from email.message import EmailMessage

logger = logging.getLogger(__name__)


def send_email(recipient, subject, body):
    """Send one plain-text email. Raises on bad input or SMTP problems."""

    if not recipient or "@" not in recipient:
        raise ValueError("A valid recipient email is required.")
    if "\n" in subject or "\r" in subject:
        raise ValueError("Subject must be a single line.")

    host = os.environ.get("CERTIFY_SMTP_HOST")
    port = int(os.environ.get("CERTIFY_SMTP_PORT", "587"))
    username = os.environ.get("CERTIFY_SMTP_USERNAME")
    password = os.environ.get("CERTIFY_SMTP_PASSWORD")
    sender = os.environ.get("CERTIFY_SMTP_FROM") or username

    if not all([host, username, password, sender]):
        raise RuntimeError("SMTP configuration is incomplete.")

    message = EmailMessage()
    message["Subject"] = subject
    message["From"] = sender
    message["To"] = recipient
    message.set_content(body)

    context = ssl.create_default_context()
    with smtplib.SMTP(host, port, timeout=20) as server:
        server.ehlo()
        server.starttls(context=context)
        server.ehlo()
        server.login(username, password)
        server.send_message(message)

    return True


def notify(recipient, subject, body):
    """Best-effort wrapper: returns True/False, never raises."""

    try:
        return bool(send_email(recipient, subject, body))
    except Exception:  # noqa: BLE001 - notification must not break the caller
        logger.warning("Notification email to a recipient could not be sent.")
        return False
