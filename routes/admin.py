"""Administrator area (role-based access control on every route)."""
from datetime import timedelta

from flask import Blueprint, flash, g, redirect, render_template, request, url_for
from sqlalchemy import func, or_
from sqlalchemy.orm import joinedload

from extensions import db
from models import LoginAttempt, ROLE_ADMIN, SecurityLog, User, utcnow
from security.analytics import daily_login_series
from security.audit import log_event
from security.authentication import admin_required
from security.protection import clean, escape_like

bp = Blueprint("admin", __name__, url_prefix="/admin")

PER_PAGE = 10


def _like(column, term):
    return column.ilike(f"%{escape_like(term)}%", escape="\\")


@bp.route("/")
@admin_required
def dashboard():
    now = utcnow()
    day_ago = now - timedelta(hours=24)
    stats = {
        "total_users": User.query.count(),
        "active_users": User.query.filter_by(is_active_account=True).count(),
        "locked": User.query.filter(User.locked_until.isnot(None), User.locked_until > now).count(),
        "attempts": LoginAttempt.query.count(),
        "failed_24h": LoginAttempt.query.filter(LoginAttempt.success.is_(False),
                                                LoginAttempt.created_at >= day_ago).count(),
        "twofa": User.query.filter_by(totp_enabled=True).count(),
    }
    recent = (SecurityLog.query.options(joinedload(SecurityLog.user))
              .order_by(SecurityLog.created_at.desc(), SecurityLog.id.desc()).limit(10).all())
    severity_rows = dict(db.session.query(SecurityLog.severity, func.count(SecurityLog.id))
                         .group_by(SecurityLog.severity).all())
    severity = {"labels": ["info", "warning", "critical"],
                "values": [severity_rows.get(k, 0) for k in ("info", "warning", "critical")]}
    top_ips = (db.session.query(LoginAttempt.ip_address, func.count(LoginAttempt.id))
               .filter(LoginAttempt.success.is_(False), LoginAttempt.created_at >= day_ago)
               .group_by(LoginAttempt.ip_address)
               .order_by(func.count(LoginAttempt.id).desc()).limit(5).all())
    return render_template("admin_dashboard.html", stats=stats, recent=recent, severity_chart=severity,
                           chart=daily_login_series(7), top_ips=top_ips)


@bp.route("/users")
@admin_required
def users():
    q = clean(request.args.get("q", ""), 60)
    status = request.args.get("status", "all")
    page = request.args.get("page", 1, type=int)
    query = User.query
    if q:
        query = query.filter(or_(_like(User.username, q), _like(User.email, q), _like(User.full_name, q)))
    now = utcnow()
    if status == "locked":
        query = query.filter(User.locked_until.isnot(None), User.locked_until > now)
    elif status == "inactive":
        query = query.filter(User.is_active_account.is_(False))
    elif status == "active":
        query = query.filter(User.is_active_account.is_(True))
    elif status == "admin":
        query = query.filter(User.role == ROLE_ADMIN)
    else:
        status = "all"
    pagination = query.order_by(User.created_at.desc(), User.id.desc()).paginate(
        page=max(page, 1), per_page=PER_PAGE, error_out=False)
    return render_template("admin_users.html", pagination=pagination, q=q, status=status)


@bp.route("/users/<int:user_id>/unlock", methods=["POST"])
@admin_required
def unlock_user(user_id):
    target = db.get_or_404(User, user_id)
    target.failed_attempts = 0
    target.locked_until = None
    db.session.commit()
    log_event("account_unlocked", f"Admin {g.user.username} unlocked {target.username}", user=target)
    flash(f"{target.username} has been unlocked.", "success")
    return redirect(url_for("admin.users"))


@bp.route("/users/<int:user_id>/toggle-active", methods=["POST"])
@admin_required
def toggle_active(user_id):
    target = db.get_or_404(User, user_id)
    active_admins = User.query.filter_by(role=ROLE_ADMIN, is_active_account=True).count()
    if target.id == g.user.id:
        flash("You cannot deactivate your own account.", "warning")
    elif target.is_admin and target.is_active_account and active_admins <= 1:
        flash("At least one active administrator must remain.", "warning")
    else:
        target.is_active_account = not target.is_active_account
        if not target.is_active_account:
            target.rotate_session()  # kills any live session immediately
        db.session.commit()
        state = "activated" if target.is_active_account else "deactivated"
        log_event(f"account_{state}", f"Admin {g.user.username} {state} {target.username}",
                  user=target, severity="warning")
        flash(f"{target.username} has been {state}.", "success")
    return redirect(url_for("admin.users"))


@bp.route("/logs")
@admin_required
def logs():
    view = "attempts" if request.args.get("view") == "attempts" else "events"
    q = clean(request.args.get("q", ""), 60)
    severity = request.args.get("severity", "")
    event_type = clean(request.args.get("event", ""), 50)
    page = request.args.get("page", 1, type=int)

    if view == "attempts":
        query = LoginAttempt.query.options(joinedload(LoginAttempt.user))
        if q:
            query = query.filter(or_(_like(LoginAttempt.identifier, q), _like(LoginAttempt.ip_address, q),
                                     _like(LoginAttempt.reason, q)))
        if request.args.get("result") in ("success", "failed"):
            query = query.filter(LoginAttempt.success.is_(request.args.get("result") == "success"))
        pagination = query.order_by(LoginAttempt.created_at.desc(), LoginAttempt.id.desc()).paginate(
            page=max(page, 1), per_page=15, error_out=False)
    else:
        query = SecurityLog.query.options(joinedload(SecurityLog.user))
        if q:
            query = query.filter(or_(_like(SecurityLog.description, q), _like(SecurityLog.ip_address, q),
                                     _like(SecurityLog.event_type, q)))
        if severity in ("info", "warning", "critical"):
            query = query.filter(SecurityLog.severity == severity)
        if event_type:
            query = query.filter(SecurityLog.event_type == event_type)
        pagination = query.order_by(SecurityLog.created_at.desc(), SecurityLog.id.desc()).paginate(
            page=max(page, 1), per_page=15, error_out=False)
    event_types = [r[0] for r in db.session.query(SecurityLog.event_type).distinct()
                   .order_by(SecurityLog.event_type).all()]
    return render_template("admin_logs.html", pagination=pagination, view=view, q=q,
                           severity=severity, event_type=event_type, event_types=event_types,
                           result=request.args.get("result", ""))
