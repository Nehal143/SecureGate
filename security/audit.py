"""Security event logging and login-attempt tracking."""
from extensions import db
from models import LoginAttempt, SecurityLog
from security.protection import clean, client_ip, user_agent


def log_event(event_type, description, user=None, severity="info", user_id=None, commit=True):
    entry = SecurityLog(
        user_id=user.id if user is not None else user_id,
        event_type=event_type,
        severity=severity,
        description=clean(description, 500),
        ip_address=client_ip(),
        user_agent=user_agent(),
    )
    db.session.add(entry)
    if commit:
        db.session.commit()
    return entry


def record_attempt(identifier, user, success, reason, commit=False):
    attempt = LoginAttempt(
        user_id=user.id if user is not None else None,
        identifier=clean(identifier, 254),
        ip_address=client_ip(),
        user_agent=user_agent(),
        success=success,
        reason=reason,
    )
    db.session.add(attempt)
    if commit:
        db.session.commit()
    return attempt
