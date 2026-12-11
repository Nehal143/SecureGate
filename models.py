"""SQLAlchemy models for SecureGate."""
import math
import secrets
from datetime import datetime, timedelta, timezone

from sqlalchemy import CheckConstraint, Index, UniqueConstraint

from extensions import db
from security.crypto import decrypt_text, encrypt_text
from security.password import hash_password, verify_password

ROLE_USER = "user"
ROLE_ADMIN = "admin"


def utcnow():
    """Naive UTC timestamp (SQLite stores naive datetimes)."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


def new_session_nonce():
    return secrets.token_hex(16)


class User(db.Model):
    __tablename__ = "users"
    __table_args__ = (CheckConstraint("role IN ('user', 'admin')", name="ck_users_role"),)

    id = db.Column(db.Integer, primary_key=True)
    full_name = db.Column(db.String(80), nullable=False)
    username = db.Column(db.String(30), nullable=False, unique=True, index=True)
    email = db.Column(db.String(254), nullable=False, unique=True, index=True)
    password_hash = db.Column(db.String(255), nullable=False)
    role = db.Column(db.String(10), nullable=False, default=ROLE_USER, index=True)
    is_active_account = db.Column(db.Boolean, nullable=False, default=True, index=True)

    failed_attempts = db.Column(db.Integer, nullable=False, default=0)
    locked_until = db.Column(db.DateTime, nullable=True, index=True)
    last_login_at = db.Column(db.DateTime, nullable=True)
    previous_login_at = db.Column(db.DateTime, nullable=True)
    last_login_ip = db.Column(db.String(45), nullable=True)
    password_changed_at = db.Column(db.DateTime, nullable=False, default=utcnow)

    totp_secret_enc = db.Column(db.Text, nullable=True)  # Fernet-encrypted
    totp_enabled = db.Column(db.Boolean, nullable=False, default=False)
    totp_last_step = db.Column(db.Integer, nullable=False, default=0)  # replay protection

    session_nonce = db.Column(db.String(64), nullable=False, default=new_session_nonce)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)
    updated_at = db.Column(db.DateTime, nullable=False, default=utcnow, onupdate=utcnow)

    login_attempts = db.relationship("LoginAttempt", back_populates="user", passive_deletes=True)
    security_logs = db.relationship("SecurityLog", back_populates="user", passive_deletes=True)
    reset_tokens = db.relationship("PasswordResetToken", back_populates="user",
                                   cascade="all, delete-orphan")
    recovery_codes = db.relationship("RecoveryCode", back_populates="user",
                                     cascade="all, delete-orphan")

    # ---- password -------------------------------------------------------
    def set_password(self, raw):
        self.password_hash = hash_password(raw)
        self.password_changed_at = utcnow()
        self.session_nonce = new_session_nonce()  # signs out every other session

    def check_password(self, raw):
        return verify_password(self.password_hash, raw)

    def rotate_session(self):
        self.session_nonce = new_session_nonce()

    # ---- state ----------------------------------------------------------
    @property
    def is_admin(self):
        return self.role == ROLE_ADMIN

    @property
    def is_locked(self):
        return self.locked_until is not None and self.locked_until > utcnow()

    @property
    def lock_minutes_remaining(self):
        if not self.is_locked:
            return 0
        return max(1, math.ceil((self.locked_until - utcnow()).total_seconds() / 60))

    # ---- 2FA secret (encrypted at rest) ---------------------------------
    def get_totp_secret(self):
        return decrypt_text(self.totp_secret_enc) if self.totp_secret_enc else None

    def set_totp_secret(self, secret):
        self.totp_secret_enc = encrypt_text(secret) if secret else None

    # ---- dashboard helpers ----------------------------------------------
    def unused_recovery_codes(self):
        return RecoveryCode.query.filter_by(user_id=self.id, used_at=None).count()

    def security_overview(self):
        now = utcnow()
        failed_24h = LoginAttempt.query.filter(
            LoginAttempt.user_id == self.id,
            LoginAttempt.success.is_(False),
            LoginAttempt.created_at >= now - timedelta(hours=24),
        ).count()
        checks = [
            ("Strong password policy enforced", True, 25),
            ("Two-factor authentication enabled", self.totp_enabled, 35),
            ("Password changed in the last 90 days",
             bool(self.password_changed_at and (now - self.password_changed_at).days < 90), 20),
            ("No failed sign-ins in the last 24 hours", failed_24h == 0, 10),
            ("Recovery codes available", self.totp_enabled and self.unused_recovery_codes() > 0, 10),
        ]
        score = sum(points for _, ok, points in checks if ok)
        level = "Strong" if score >= 80 else "Moderate" if score >= 55 else "At risk"
        tone = {"Strong": "success", "Moderate": "warning", "At risk": "danger"}[level]
        return {"score": score, "level": level, "tone": tone,
                "checks": [{"label": l, "ok": ok, "points": p} for l, ok, p in checks]}

    def __repr__(self):
        return f"<User {self.username}>"


class LoginAttempt(db.Model):
    __tablename__ = "login_attempts"
    __table_args__ = (
        Index("ix_login_attempts_user_created", "user_id", "created_at"),
        Index("ix_login_attempts_ip_created", "ip_address", "created_at"),
    )

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    identifier = db.Column(db.String(254), nullable=False)
    ip_address = db.Column(db.String(45), nullable=False)
    user_agent = db.Column(db.String(255), nullable=True)
    success = db.Column(db.Boolean, nullable=False, default=False, index=True)
    reason = db.Column(db.String(40), nullable=False)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow, index=True)

    user = db.relationship("User", back_populates="login_attempts")


class SecurityLog(db.Model):
    __tablename__ = "security_logs"
    __table_args__ = (Index("ix_security_logs_type_created", "event_type", "created_at"),)

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="SET NULL"),
                        nullable=True, index=True)
    event_type = db.Column(db.String(50), nullable=False, index=True)
    severity = db.Column(db.String(10), nullable=False, default="info", index=True)
    description = db.Column(db.String(500), nullable=False)
    ip_address = db.Column(db.String(45), nullable=True)
    user_agent = db.Column(db.String(255), nullable=True)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow, index=True)

    user = db.relationship("User", back_populates="security_logs")


class PasswordResetToken(db.Model):
    __tablename__ = "password_reset_tokens"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="CASCADE"),
                        nullable=False, index=True)
    token_hash = db.Column(db.String(64), nullable=False, unique=True, index=True)  # SHA-256
    expires_at = db.Column(db.DateTime, nullable=False)
    used_at = db.Column(db.DateTime, nullable=True)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)
    requested_ip = db.Column(db.String(45), nullable=True)

    user = db.relationship("User", back_populates="reset_tokens")


class RecoveryCode(db.Model):
    __tablename__ = "recovery_codes"
    __table_args__ = (UniqueConstraint("user_id", "code_hash", name="uq_recovery_user_code"),)

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="CASCADE"),
                        nullable=False, index=True)
    code_hash = db.Column(db.String(64), nullable=False)  # HMAC-SHA256
    used_at = db.Column(db.DateTime, nullable=True)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)

    user = db.relationship("User", back_populates="recovery_codes")
