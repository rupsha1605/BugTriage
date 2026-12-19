import statistics
from datetime import datetime, timedelta

from sqlalchemy import func

from .. import db
from ..models import UNRESOLVED, Bug, BugHistory, Project, User


def summary(now=None):
    now = now or datetime.utcnow()
    unresolved = Bug.query.filter(Bug.status.in_(UNRESOLVED)).all()
    assessed = [(b, b.assess(now)) for b in unresolved]

    by = lambda col: dict(db.session.query(col, func.count(Bug.id)).group_by(col).all())  # noqa: E731
    by_project = dict(db.session.query(Project.name, func.count(Bug.id)).join(Bug).group_by(Project.name).all())
    by_dev = dict(db.session.query(User.name, func.count(Bug.id)).join(Bug, Bug.assignee_id == User.id)
                  .filter(Bug.status.in_(UNRESOLVED)).group_by(User.name).all())

    hours = [(r - c).total_seconds() / 3600 for c, r in
             db.session.query(Bug.created_at, Bug.resolved_at).filter(Bug.resolved_at.isnot(None)).all()]
    since = (now - timedelta(days=13)).replace(hour=0, minute=0, second=0, microsecond=0)
    created = {str(d): n for d, n in db.session.query(func.date(Bug.created_at), func.count(Bug.id))
               .filter(Bug.created_at >= since).group_by(func.date(Bug.created_at)).all()}
    resolved = {str(d): n for d, n in db.session.query(func.date(Bug.resolved_at), func.count(Bug.id))
                .filter(Bug.resolved_at >= since).group_by(func.date(Bug.resolved_at)).all()}
    days = [(since + timedelta(days=i)).strftime("%Y-%m-%d") for i in range(14)]

    return {
        "total": db.session.query(func.count(Bug.id)).scalar(),
        "unresolved": len(unresolved),
        "critical_high": sum(1 for b, a in assessed if a["effective"] in ("Critical", "High")),
        "unassigned": sum(1 for b in unresolved if b.assignee_id is None),
        "overdue": sum(1 for _, a in assessed if a["overdue"]),
        "reopened": db.session.query(func.count(func.distinct(BugHistory.bug_id)))
        .filter(BugHistory.field == "status", BugHistory.new_value == "Reopened").scalar(),
        "duplicates": Bug.query.filter(Bug.duplicate_of_id.isnot(None)).count(),
        "avg_resolution_h": round(statistics.mean(hours), 1) if hours else None,
        "median_resolution_h": round(statistics.median(hours), 1) if hours else None,
        "by_severity": by(Bug.severity), "by_status": by(Bug.status),
        "by_project": by_project, "by_developer": by_dev,
        "trend": {"days": days, "created": [created.get(d, 0) for d in days],
                  "resolved": [resolved.get(d, 0) for d in days]},
    }


def ranked_queue(now=None):
    from ..services.prioritization import RANK

    rows = [(b, b.assess(now)) for b in Bug.query.filter(Bug.status.in_(UNRESOLVED)).all()]
    rows.sort(key=lambda r: (RANK[r[1]["effective"]], -r[1]["score"], r[0].created_at))
    return rows
