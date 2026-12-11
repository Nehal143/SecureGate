"""Email delivery. Credentials come from environment variables only.

Development mode (no MAIL_SERVER configured): messages are printed to the console, saved to
instance/dev_mail.log and kept in OUTBOX so password reset can be tested without SMTP.
"""
import smtplib
import ssl
import threading
from email.message import EmailMessage

from flask import current_app

OUTBOX = []  # in-memory copy of messages generated in development/testing mode


def mail_configured():
    cfg = current_app.config
    return bool(cfg["MAIL_SERVER"] and cfg["MAIL_USERNAME"] and cfg["MAIL_PASSWORD"])


def send_email(to, subject, body):
    """Send an email. Returns 'sent', 'queued', 'dev' or 'failed'."""
    app = current_app._get_current_object()
    cfg = app.config
    if not mail_configured():
        if cfg["DEV_MODE"] or cfg.get("TESTING"):
            OUTBOX.append({"to": to, "subject": subject, "body": body})
            del OUTBOX[:-50]
            app.logger.info("[DEV MAIL] to=%s subject=%s\n%s", to, subject, body)
            try:
                with open(cfg["DEV_MAIL_FILE"], "a", encoding="utf-8") as fh:
                    fh.write(f"--- To: {to} | Subject: {subject}\n{body}\n\n")
            except OSError:
                pass
            return "dev"
        app.logger.warning("Email not configured; message to %s was not sent.", to)
        return "failed"

    message = EmailMessage()  # rejects header-injection (newlines) automatically
    message["Subject"] = subject
    message["From"] = cfg["MAIL_FROM"] or cfg["MAIL_USERNAME"]
    message["To"] = to
    message.set_content(body)

    def deliver():
        with app.app_context():
            try:
                context = ssl.create_default_context()
                if cfg["MAIL_USE_SSL"]:
                    server = smtplib.SMTP_SSL(cfg["MAIL_SERVER"], cfg["MAIL_PORT"], timeout=10, context=context)
                else:
                    server = smtplib.SMTP(cfg["MAIL_SERVER"], cfg["MAIL_PORT"], timeout=10)
                with server:
                    if cfg["MAIL_USE_TLS"] and not cfg["MAIL_USE_SSL"]:
                        server.starttls(context=context)
                    server.login(cfg["MAIL_USERNAME"], cfg["MAIL_PASSWORD"])
                    server.send_message(message)
            except Exception:  # noqa: BLE001 - never crash a request because of SMTP
                app.logger.exception("Email delivery failed")

    # Sent in a background thread so response time never reveals whether an account exists.
    threading.Thread(target=deliver, daemon=True).start()
    return "queued"
