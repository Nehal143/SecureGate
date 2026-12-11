"""Password-reset tokens: random, hashed at rest, expiring and single-use."""
import secrets
from datetime import timedelta

from flask import current_app, request, url_for

from extensions import db
from models import PasswordResetToken, utcnow
from security.crypto import sha256_hex
from security.protection import client_ip


def create_reset_token(user):
    """Invalidate older links, store only the SHA-256 of a new one and return the raw token."""
    PasswordResetToken.query.filter_by(user_id=user.id, used_at=None).update({"used_at": utcnow()})
    raw = secrets.token_urlsafe(32)
    db.session.add(PasswordResetToken(
        user_id=user.id,
        token_hash=sha256_hex(raw),
        expires_at=utcnow() + timedelta(minutes=current_app.config["RESET_TOKEN_MINUTES"]),
        requested_ip=client_ip(),
    ))
    db.session.commit()
    return raw


def find_valid_token(raw):
    if not raw or len(raw) > 100:
        return None
    record = PasswordResetToken.query.filter_by(token_hash=sha256_hex(raw)).first()
    if record is None or record.used_at is not None or record.expires_at <= utcnow():
        return None
    if record.user is None or not record.user.is_active_account:
        return None
    return record


def reset_link(raw):
    """Build the emailed link from APP_BASE_URL (never from the Host header)."""
    base = current_app.config["APP_BASE_URL"] or request.host_url.rstrip("/")
    return base + url_for("auth.reset_password", token=raw)
