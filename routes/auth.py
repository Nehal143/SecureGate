"""Registration, login (user + admin portal), 2FA verification, logout and password recovery."""
from flask import Blueprint, current_app, flash, g, redirect, render_template, request, session, url_for
from sqlalchemy.exc import IntegrityError

from extensions import db, limiter
from forms import (ForgotPasswordForm, LoginForm, RegistrationForm, ResetPasswordForm,
                   TwoFactorForm)
from models import PasswordResetToken, User, utcnow
from security.audit import log_event
from security.authentication import (authenticate, clear_pending, get_pending_user, login_user,
                                     logout_user, register_failed_attempt, start_2fa_challenge)
from security.mailer import mail_configured, send_email
from security.protection import is_safe_next
from security.tokens import create_reset_token, find_valid_token, reset_link
from security.twofactor import remaining_codes_hint, verify_second_factor

bp = Blueprint("auth", __name__)

GENERIC_FAILURE = "Invalid credentials. Check your username/email and password and try again."


def _after_login(user, next_url, admin_portal, new_device):
    flash(f"Welcome back, {user.full_name}.", "success")
    if new_device:
        flash("This browser or device has not been used with your account before. "
              "A notification was recorded in your security log.", "warning")
    if admin_portal and user.is_admin:
        return redirect(url_for("admin.dashboard"))
    if is_safe_next(next_url):
        return redirect(next_url)
    return redirect(url_for("admin.dashboard" if user.is_admin else "user.dashboard"))


def _handle_login(form, admin_portal):
    """Shared by /login and /admin/login. Returns a redirect response or None (show errors)."""
    next_url = request.args.get("next", "")
    result = authenticate(form.identifier.data, form.password.data)
    if result.status == "locked":
        flash(f"Too many failed attempts. This account is locked for about "
              f"{result.minutes} more minute(s).", "danger")
        return None
    if result.status == "inactive":
        flash("This account has been deactivated. Contact an administrator.", "danger")
        return None
    if result.status != "ok":
        flash(GENERIC_FAILURE, "danger")
        return None

    user = result.user
    if admin_portal and not user.is_admin:
        log_event("admin_login_denied", f"{user.username} used the admin portal without admin rights",
                  user=user, severity="warning")
        flash(GENERIC_FAILURE, "danger")
        return None
    if user.totp_enabled:
        start_2fa_challenge(user, next_url if is_safe_next(next_url) else "", admin_portal)
        return redirect(url_for("auth.verify_2fa"))
    new_device = login_user(user)
    return _after_login(user, next_url, admin_portal, new_device)


@bp.route("/register", methods=["GET", "POST"])
@limiter.limit("10 per hour", methods=["POST"])
def register():
    if g.user:
        return redirect(url_for("user.dashboard"))
    form = RegistrationForm()
    if form.validate_on_submit():
        user = User(full_name=form.full_name.data.strip(),
                    username=form.username.data.strip().lower(),
                    email=form.email.data.strip().lower())  # role is never read from the form
        user.set_password(form.password.data)
        db.session.add(user)
        try:
            db.session.commit()
        except IntegrityError:
            db.session.rollback()
            flash("That username or email is already registered.", "danger")
            return render_template("register.html", form=form), 409
        log_event("user_registered", f"New account created: {user.username}", user=user)
        flash("Account created. You can sign in now.", "success")
        return redirect(url_for("auth.login"))
    return render_template("register.html", form=form), (422 if form.errors else 200)


@bp.route("/login", methods=["GET", "POST"])
@limiter.limit("10 per minute", methods=["POST"])
def login():
    if g.user:
        return redirect(url_for("admin.dashboard" if g.user.is_admin else "user.dashboard"))
    form = LoginForm()
    if form.validate_on_submit():
        response = _handle_login(form, admin_portal=False)
        if response is not None:
            return response
    next_url = request.args.get("next", "")
    return render_template("login.html", form=form, next_url=next_url if is_safe_next(next_url) else None)


@bp.route("/admin/login", methods=["GET", "POST"])
@limiter.limit("5 per minute", methods=["POST"])
def admin_login():
    if g.user and g.user.is_admin:
        return redirect(url_for("admin.dashboard"))
    form = LoginForm()
    if form.validate_on_submit():
        response = _handle_login(form, admin_portal=True)
        if response is not None:
            return response
    return render_template("admin_login.html", form=form)


@bp.route("/verify-2fa", methods=["GET", "POST"])
@limiter.limit("10 per minute", methods=["POST"])
def verify_2fa():
    user = get_pending_user()
    if user is None:
        flash("Your verification session expired. Please sign in again.", "warning")
        return redirect(url_for("auth.login"))
    form = TwoFactorForm()
    if form.validate_on_submit():
        if user.is_locked:
            clear_pending()
            flash("This account is temporarily locked.", "danger")
            return redirect(url_for("auth.login"))
        method = verify_second_factor(user, form.code.data)
        if method:
            next_url, admin_portal = session.get("pending_next", ""), session.get("pending_admin", False)
            clear_pending()
            new_device = login_user(user)
            if method == "recovery":
                log_event("recovery_code_used", f"{user.username} signed in with a recovery code",
                          user=user, severity="warning")
                flash(f"Recovery code accepted. {remaining_codes_hint(user)}", "warning")
            return _after_login(user, next_url, admin_portal, new_device)
        result = register_failed_attempt(user, user.username, "2fa_failed")
        db.session.commit()
        if result.status == "locked":
            clear_pending()
            flash(f"Too many failed attempts. The account is locked for {result.minutes} minutes.", "danger")
            return redirect(url_for("auth.login"))
        flash("Invalid or expired verification code.", "danger")
    return render_template("verify_2fa.html", form=form)


@bp.route("/logout", methods=["POST"])
def logout():
    logout_user()
    flash("You have been signed out.", "info")
    return redirect(url_for("auth.login"))


@bp.route("/forgot-password", methods=["GET", "POST"])
@limiter.limit("5 per hour", methods=["POST"])
def forgot_password():
    form = ForgotPasswordForm()
    dev_link = None
    submitted = False
    if form.validate_on_submit():
        submitted = True
        user = User.query.filter_by(email=form.email.data.strip().lower()).first()
        if user and user.is_active_account:
            raw = create_reset_token(user)
            link = reset_link(raw)
            log_event("password_reset_requested", f"Password reset requested for {user.username}", user=user)
            send_email(user.email, "Reset your SecureGate password",
                       f"Hello {user.full_name},\n\nUse the link below to choose a new password. "
                       f"It expires in {current_app.config['RESET_TOKEN_MINUTES']} minutes and works once.\n\n"
                       f"{link}\n\nIf you did not request this, ignore this email.\n")
            # Development convenience only: localhost + no SMTP configured + DEV_MODE
            if (current_app.config["DEV_MODE"] and not mail_configured()
                    and request.remote_addr in ("127.0.0.1", "::1")):
                dev_link = link
        else:
            log_event("password_reset_unknown", "Password reset requested for an unregistered email",
                      severity="info")
        form = ForgotPasswordForm(formdata=None)
    return render_template("forgot_password.html", form=form, submitted=submitted, dev_link=dev_link)


@bp.route("/reset-password/<token>", methods=["GET", "POST"])
@limiter.limit("10 per hour", methods=["POST"])
def reset_password(token):
    record = find_valid_token(token)
    if record is None:
        return render_template("reset_password.html", invalid=True, form=None), 400
    user = record.user
    form = ResetPasswordForm(user=user)
    if form.validate_on_submit():
        user.set_password(form.password.data)  # also signs out all existing sessions
        record.used_at = utcnow()
        PasswordResetToken.query.filter_by(user_id=user.id, used_at=None).update({"used_at": utcnow()})
        user.failed_attempts = 0
        user.locked_until = None
        db.session.commit()
        log_event("password_reset_completed", f"Password reset completed for {user.username}",
                  user=user, severity="warning")
        send_email(user.email, "Your SecureGate password was changed",
                   f"Hello {user.full_name},\n\nYour password was just reset. If this was not you, "
                   "contact an administrator immediately.\n")
        flash("Password updated. Sign in with your new password.", "success")
        return redirect(url_for("auth.login"))
    return render_template("reset_password.html", invalid=False, form=form, token=token)
