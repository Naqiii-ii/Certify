import os
import smtplib
import ssl
from email.message import EmailMessage


def send_otp_email(recipient, otp, purpose="login"):
    """Send a one-time password to the registered email."""

    if not recipient or "@" not in recipient:
        raise ValueError("A valid recipient email is required.")

    host = os.environ.get("CERTIFY_SMTP_HOST")
    port = int(os.environ.get("CERTIFY_SMTP_PORT", "587"))
    username = os.environ.get("CERTIFY_SMTP_USERNAME")
    password = os.environ.get("CERTIFY_SMTP_PASSWORD")
    sender = os.environ.get("CERTIFY_SMTP_FROM") or username

    if not all([host, username, password, sender]):
        raise RuntimeError("SMTP configuration is incomplete.")

    if purpose == "registration":
        subject = "CERTIFY Email Verification"
        heading = "Verify your email address"
    else:
        subject = "CERTIFY Login Verification"
        heading = "Your login verification code"

    message = EmailMessage()
    message["Subject"] = subject
    message["From"] = sender
    message["To"] = recipient

    message.set_content(
        f"""
CERTIFY

{heading}

Your one-time verification code is:

{otp}

This code expires in 5 minutes.
Do not share this code with anyone.

If you did not request this code, you can ignore this email.
"""
    )

    context = ssl.create_default_context()

    with smtplib.SMTP(host, port, timeout=20) as server:
        server.ehlo()
        server.starttls(context=context)
        server.ehlo()
        server.login(username, password)
        server.send_message(message)

    return True
