"""SMTP delivery for account verification messages."""

from __future__ import annotations

import smtplib
from email.message import EmailMessage
from urllib.parse import quote

from backend.config import BackendSettings


def email_delivery_configured(settings: BackendSettings) -> bool:
    return bool(settings.smtp_host and (settings.smtp_sender or settings.smtp_username))


def send_verification_email(
    settings: BackendSettings,
    recipient: str,
    raw_token: str,
) -> None:
    """Send a one-time email verification link using the configured SMTP server."""
    if not email_delivery_configured(settings):
        raise RuntimeError("SMTP host and sender must be configured")
    if settings.smtp_ssl and settings.smtp_starttls:
        raise RuntimeError("Configure either SMTP SSL or STARTTLS, not both")

    sender = settings.smtp_sender or settings.smtp_username
    verification_url = (
        f"{settings.email_verification_base_url.rstrip('/')}/api/auth/verify-email"
        f"?token={quote(raw_token)}"
    )
    message = EmailMessage()
    message["Subject"] = "Verify your Netmon_UI account"
    message["From"] = sender
    message["To"] = recipient
    message.set_content(
        "Verify your Netmon_UI account by opening this one-time link:\n\n"
        f"{verification_url}\n\n"
        f"The link expires in {settings.email_verification_ttl_minutes} minutes. "
        "If you did not request this account, you can ignore this message."
    )

    smtp_class = smtplib.SMTP_SSL if settings.smtp_ssl else smtplib.SMTP
    with smtp_class(settings.smtp_host, settings.smtp_port, timeout=15) as smtp:
        if settings.smtp_starttls:
            smtp.starttls()
        if settings.smtp_username:
            smtp.login(settings.smtp_username, settings.smtp_password)
        smtp.send_message(message)
