"""Authenticated user area: dashboard, profile, password change and 2FA management."""
from flask import Blueprint, flash, g, redirect, render_template, request, session, url_for
from sqlalchemy import or_

from extensions import db, limiter
from forms import (ChangePasswordForm, Disable2FAForm, ProfileForm, RegenerateCodesForm,
                   Setup2FAForm)
from models import LoginAttempt, RecoveryCode, SecurityLog
from security.analytics import daily_login_series
from security.audit import log_event
from security.authentication import login_required
from security.mailer import send_email
from security.protection import clean, escape_like
from security.twofactor import (format_secret, generate_recovery_codes, new_secret, provisioning_uri,
                                qr_data_uri, verify_second_factor, verify_totp)

bp = Blueprint("user", __name__)


def _ilike(column, like):
    return column.ilike(like, escape="\\")


@bp.route("/dashboard")
@login_required
def dashboard():
    user = g.user
    q = clean(request.args.get("q", ""), 60)
    attempts = LoginAttempt.query.filter_by(user_id=user.id)
    total = attempts.count()
    failed = attempts.filter_by(success=False).count()
    recent = attempts.order_by(LoginAttempt.created_at.desc(), LoginAttempt.id.desc()).limit(8).all()

    results = None
    if q:
        like = f"%{escape_like(q)}%"  # wildcards escaped; value is bound as a parameter by SQLAlchemy
        found_attempts = (attempts.filter(or_(_ilike(LoginAttempt.ip_address, like),
                                              _ilike(LoginAttempt.reason, like),
                                              _ilike(LoginAttempt.user_agent, like)))
                          .order_by(LoginAttempt.created_at.desc()).limit(20).all())
        found_events = (SecurityLog.query.filter(
            SecurityLog.user_id == user.id,
            or_(_ilike(SecurityLog.event_type, like), _ilike(SecurityLog.description, like)))
            .order_by(SecurityLog.created_at.desc()).limit(20).all())
        results = {"attempts": found_attempts, "events": found_events}

    return render_template(
        "dashboard.html", q=q, results=results, recent=recent,
        stats={"total": total, "failed": failed, "success": total - failed},
        overview=user.security_overview(),
        chart=daily_login_series(7, user_id=user.id),
        recovery_left=user.unused_recovery_codes() if user.totp_enabled else 0,
    )


@bp.route("/profile", methods=["GET", "POST"])
@login_required
@limiter.limit("20 per hour", methods=["POST"])
def profile():
    user = g.user
    form = ProfileForm(user=user, data={"full_name": user.full_name, "email": user.email})
    if form.validate_on_submit():
        new_email = form.email.data.strip().lower()
        email_changed = new_email != user.email
        if email_changed and not user.check_password(form.current_password.data or ""):
            form.current_password.errors.append("Enter your current password to change your email.")
        else:
            user.full_name = form.full_name.data.strip()
            if email_changed:
                old_email = user.email
                user.email = new_email
                send_email(old_email, "Your SecureGate email address was changed",
                           f"The email on account {user.username} was changed to {new_email}.\n"
                           "If this was not you, contact an administrator.\n")
                log_event("email_changed", f"{user.username} changed their email address",
                          user=user, severity="warning", commit=False)
            log_event("profile_updated", f"{user.username} updated their profile", user=user)
            flash("Profile updated.", "success")
            return redirect(url_for("user.profile"))
    return render_template("profile.html", form=form)


@bp.route("/change-password", methods=["GET", "POST"])
@login_required
@limiter.limit("10 per hour", methods=["POST"])
def change_password():
    user = g.user
    form = ChangePasswordForm(user=user)
    if form.validate_on_submit():
        user.set_password(form.new_password.data)
        db.session.commit()
        session["nonce"] = user.session_nonce  # keep THIS session, sign out all others
        log_event("password_changed", f"{user.username} changed their password", user=user,
                  severity="warning")
        send_email(user.email, "Your SecureGate password was changed",
                   "Your password was changed and other sessions were signed out. "
                   "If this was not you, reset your password immediately.\n")
        flash("Password changed. All other sessions were signed out.", "success")
        return redirect(url_for("user.dashboard"))
    if request.method == "POST":
        log_event("password_change_failed", f"{user.username} failed a password change", user=user,
                  severity="warning")
    return render_template("change_password.html", form=form)


# ------------------------------------------------------------------ two-factor management
@bp.route("/security")
@login_required
def security():
    user = g.user
    return render_template(
        "security.html", disable_form=Disable2FAForm(), regen_form=RegenerateCodesForm(),
        recovery_left=user.unused_recovery_codes() if user.totp_enabled else 0,
        overview=user.security_overview())


@bp.route("/security/2fa/setup", methods=["GET", "POST"])
@login_required
@limiter.limit("15 per hour", methods=["POST"])
def setup_2fa():
    user = g.user
    if user.totp_enabled:
        flash("Two-factor authentication is already enabled.", "info")
        return redirect(url_for("user.security"))
    form = Setup2FAForm()
    if request.method == "GET" or not user.totp_secret_enc:
        user.set_totp_secret(new_secret())  # stored encrypted, not active until verified
        user.totp_last_step = 0
        db.session.commit()
    secret = user.get_totp_secret()
    if form.validate_on_submit():
        if verify_totp(user, form.code.data):
            user.totp_enabled = True
            db.session.commit()
            codes = generate_recovery_codes(user)
            log_event("2fa_enabled", f"{user.username} enabled two-factor authentication", user=user)
            return render_template("recovery_codes.html", codes=codes, just_enabled=True)
        flash("That code is incorrect or expired. Check your phone clock and try again.", "danger")
    return render_template("setup_2fa.html", form=form,
                           qr=qr_data_uri(provisioning_uri(secret, user.email)),
                           secret=format_secret(secret))


@bp.route("/security/2fa/disable", methods=["POST"])
@login_required
@limiter.limit("5 per hour")
def disable_2fa():
    user = g.user
    form = Disable2FAForm()
    if not user.totp_enabled:
        flash("Two-factor authentication is not enabled.", "info")
    elif not form.validate_on_submit():
        flash("Enter your password and a current authenticator or recovery code.", "danger")
    elif not user.check_password(form.password.data) or not verify_second_factor(user, form.code.data):
        log_event("2fa_disable_failed", f"{user.username} failed to disable 2FA", user=user,
                  severity="warning")
        flash("Password or code was incorrect. Two-factor authentication is still on.", "danger")
    else:
        user.totp_enabled = False
        user.set_totp_secret(None)
        user.totp_last_step = 0
        RecoveryCode.query.filter_by(user_id=user.id).delete()
        db.session.commit()
        log_event("2fa_disabled", f"{user.username} disabled two-factor authentication", user=user,
                  severity="warning")
        flash("Two-factor authentication disabled.", "warning")
    return redirect(url_for("user.security"))


@bp.route("/security/2fa/recovery-codes", methods=["POST"])
@login_required
@limiter.limit("5 per hour")
def regenerate_codes():
    user = g.user
    form = RegenerateCodesForm()
    if not user.totp_enabled:
        flash("Enable two-factor authentication first.", "info")
    elif not form.validate_on_submit() or not user.check_password(form.password.data):
        flash("Incorrect password. Your existing recovery codes are unchanged.", "danger")
    else:
        codes = generate_recovery_codes(user)
        log_event("recovery_codes_regenerated", f"{user.username} generated new recovery codes",
                  user=user, severity="warning")
        return render_template("recovery_codes.html", codes=codes, just_enabled=False)
    return redirect(url_for("user.security"))
