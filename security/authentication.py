"""Authentication core: lockout, secure sessions, 2FA challenge state and access control."""
import hmac
import time
from collections import namedtuple
from datetime import timedelta
from functools import wraps

from flask import abort, current_app, flash, g, redirect, request, session, url_for
from sqlalchemy import or_

from extensions import db
from models import LoginAttempt, User, utcnow
from security.audit import log_event, record_attempt
from security.mailer import send_email
from security.password import burn_password_check
from security.protection import client_ip, clean, user_agent

AuthResult = namedtuple("AuthResult", "status user minutes")  # status: ok|invalid|locked|inactive


# --------------------------------------------------------------------------- credentials
def authenticate(identifier, password):
    """Verify credentials with lockout handling. Never reveals whether an account exists."""
    ident = clean(identifier, 254).lower()
    user = User.query.filter(or_(User.username == ident, User.email == ident)).first()
    if user is None:
        burn_password_check(password)
        record_attempt(ident, None, False, "unknown_user")
        log_event("login_failed", "Sign-in attempt for an unknown account", severity="warning")
        return AuthResult("invalid", None, 0)

    cfg = current_app.config
    if user.locked_until is not None and user.locked_until <= utcnow():
        user.failed_attempts = 0  # lockout period is over
        user.locked_until = None
    if user.is_locked:
        burn_password_check(password)
        record_attempt(ident, user, False, "locked")
        log_event("login_blocked", f"Sign-in blocked: {user.username} is locked", user=user,
                  severity="warning")
        return AuthResult("locked", user, user.lock_minutes_remaining)

    if not user.check_password(password):
        return register_failed_attempt(user, ident, "bad_password")
    if not user.is_active_account:
        record_attempt(ident, user, False, "inactive")
        log_event("login_inactive", f"Deactivated account {user.username} tried to sign in",
                  user=user, severity="warning")
        return AuthResult("inactive", user, 0)
    return AuthResult("ok", user, 0)


def register_failed_attempt(user, ident, reason):
    """Count a failure (password or 2FA); lock the account when the limit is reached."""
    cfg = current_app.config
    user.failed_attempts = (user.failed_attempts or 0) + 1
    record_attempt(ident, user, False, reason)
    if user.failed_attempts >= cfg["MAX_FAILED_ATTEMPTS"]:
        user.locked_until = utcnow() + timedelta(minutes=cfg["LOCKOUT_MINUTES"])
        log_event("account_locked",
                  f"{user.username} locked for {cfg['LOCKOUT_MINUTES']} minutes after "
                  f"{user.failed_attempts} failed attempts", user=user, severity="critical")
        return AuthResult("locked", user, cfg["LOCKOUT_MINUTES"])
    log_event("login_failed", f"Failed sign-in for {user.username} ({reason})", user=user,
              severity="warning")
    return AuthResult("invalid", user, 0)


# --------------------------------------------------------------------------- sessions
def login_user(user):
    """Create a fresh session (prevents session fixation) and update login bookkeeping."""
    new_device = _is_new_device(user)
    record_attempt(user.username, user, True, "success")
    now = time.time()
    session.clear()
    session.permanent = True
    session.update(uid=user.id, nonce=user.session_nonce, login_at=now, last_activity=now)
    user.previous_login_at = user.last_login_at
    user.last_login_at = utcnow()
    user.last_login_ip = client_ip()
    user.failed_attempts = 0
    user.locked_until = None
    log_event("login_success", f"{user.username} signed in", user=user)
    if new_device:
        notify_new_device(user)
    return new_device


def logout_user():
    if getattr(g, "user", None) is not None:
        log_event("logout", f"{g.user.username} signed out", user=g.user)
    session.clear()


def load_current_user():
    """before_request hook: restore the user and enforce idle/absolute session timeouts."""
    g.user = None
    g.session_expired = False
    if request.endpoint == "static":
        return
    uid = session.get("uid")
    if uid is None:
        return
    cfg = current_app.config
    now = time.time()
    idle = now - session.get("last_activity", 0)
    age = now - session.get("login_at", 0)
    if idle > cfg["SESSION_IDLE_SECONDS"] or age > cfg["SESSION_ABSOLUTE_SECONDS"]:
        log_event("session_expired", "Session expired", user_id=uid)
        session.clear()
        g.session_expired = True
        return
    user = db.session.get(User, uid)
    if (user is None or not user.is_active_account
            or not hmac.compare_digest(user.session_nonce, str(session.get("nonce", "")))):
        session.clear()
        return
    g.user = user
    session["last_activity"] = now


# ---- pending two-factor challenge (between password check and OTP check)
def start_2fa_challenge(user, next_url=None, admin_portal=False):
    session.clear()
    session.update(pending_uid=user.id, pending_at=time.time(),
                   pending_next=next_url or "", pending_admin=bool(admin_portal))


def get_pending_user():
    uid = session.get("pending_uid")
    if uid is None:
        return None
    if time.time() - session.get("pending_at", 0) > current_app.config["PENDING_2FA_SECONDS"]:
        clear_pending()
        return None
    user = db.session.get(User, uid)
    if user is None or not user.is_active_account:
        clear_pending()
        return None
    return user


def clear_pending():
    for key in ("pending_uid", "pending_at", "pending_next", "pending_admin"):
        session.pop(key, None)


# --------------------------------------------------------------------------- new device alert
def _is_new_device(user):
    ever = LoginAttempt.query.filter_by(user_id=user.id, success=True).first()
    if ever is None:
        return False  # first ever login is not "new"
    seen = LoginAttempt.query.filter_by(user_id=user.id, success=True, user_agent=user_agent()).first()
    return seen is None


def notify_new_device(user):
    log_event("new_device_login", f"New device sign-in for {user.username}", user=user,
              severity="warning")
    send_email(
        user.email, "New sign-in to your SecureGate account",
        f"Hello {user.full_name},\n\nYour account was just accessed from a new device.\n"
        f"IP address: {client_ip()}\nBrowser: {user_agent()}\n\n"
        "If this was you, no action is needed. If not, reset your password immediately.\n",
    )


# --------------------------------------------------------------------------- decorators
def _current_path():
    return request.full_path.rstrip("?") if request.method == "GET" else None


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if g.user is None:
            if g.get("session_expired"):
                flash("Your session expired after a period of inactivity. Please sign in again.", "warning")
            else:
                flash("Please sign in to continue.", "info")
            return redirect(url_for("auth.login", next=_current_path()))
        return view(*args, **kwargs)
    return wrapped


def admin_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if g.user is None:
            if g.get("session_expired"):
                flash("Your session expired after a period of inactivity. Please sign in again.", "warning")
            else:
                flash("Administrator sign-in required.", "info")
            return redirect(url_for("auth.admin_login"))
        if not g.user.is_admin:
            log_event("unauthorized_admin_access",
                      f"{g.user.username} tried to open {request.path}", user=g.user, severity="warning")
            abort(403)
        if current_app.config["REQUIRE_ADMIN_2FA"] and not g.user.totp_enabled:
            flash("Administrators must enable two-factor authentication before using admin tools.", "warning")
            return redirect(url_for("user.setup_2fa"))
        return view(*args, **kwargs)
    return wrapped
