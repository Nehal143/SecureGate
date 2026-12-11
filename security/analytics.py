"""Small reporting helpers for dashboard charts."""
from datetime import timedelta

from sqlalchemy import func

from extensions import db
from models import LoginAttempt, utcnow


def daily_login_series(days=7, user_id=None):
    """Successful vs failed sign-ins per day for the last `days` days."""
    start = (utcnow() - timedelta(days=days - 1)).replace(hour=0, minute=0, second=0, microsecond=0)
    day = func.date(LoginAttempt.created_at)
    query = db.session.query(day, LoginAttempt.success, func.count(LoginAttempt.id)).filter(
        LoginAttempt.created_at >= start)
    if user_id is not None:
        query = query.filter(LoginAttempt.user_id == user_id)
    counts = {(str(d), bool(ok)): n for d, ok, n in query.group_by(day, LoginAttempt.success).all()}
    labels, success, failed = [], [], []
    for i in range(days):
        moment = start + timedelta(days=i)
        key = moment.date().isoformat()
        labels.append(moment.strftime("%a %d"))
        success.append(counts.get((key, True), 0))
        failed.append(counts.get((key, False), 0))
    return {"labels": labels, "success": success, "failed": failed}
