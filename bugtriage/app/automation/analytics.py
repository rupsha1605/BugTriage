from datetime import datetime, timedelta

from sqlalchemy import func

from .. import db
from ..models import Bug
from .models import BugCandidate, TestResult, TestRun, TestSuite


def summary(now=None):
    now = now or datetime.utcnow()
    counts = dict(db.session.query(TestResult.status, func.count(TestResult.id)).group_by(TestResult.status).all())
    executed = sum(counts.get(k, 0) for k in ("passed", "failed", "flaky"))
    since = (now - timedelta(days=13)).replace(hour=0, minute=0, second=0, microsecond=0)
    trend = {}
    for d, st, n in db.session.query(func.date(TestResult.created_at), TestResult.status, func.count(TestResult.id)) \
            .filter(TestResult.created_at >= since).group_by(func.date(TestResult.created_at), TestResult.status).all():
        trend.setdefault(str(d), {})[st] = n
    days = [(since + timedelta(days=i)).strftime("%Y-%m-%d") for i in range(14)]
    prone = db.session.query(TestSuite.name, func.count(TestResult.id)).join(TestRun, TestRun.suite_id == TestSuite.id) \
        .join(TestResult, TestResult.run_id == TestRun.id).filter(TestResult.status == "failed") \
        .group_by(TestSuite.name).order_by(func.count(TestResult.id).desc()).limit(5).all()
    recurring = BugCandidate.query.filter(BugCandidate.occurrences > 1).order_by(BugCandidate.occurrences.desc()).limit(5).all()
    st = dict(db.session.query(BugCandidate.status, func.count(BugCandidate.id)).group_by(BugCandidate.status).all())
    reviewed = sum(st.get(k, 0) for k in ("confirmed", "rejected", "linked"))
    avg = db.session.query(func.avg(TestResult.duration_ms)).filter(TestResult.status.in_(("passed", "failed", "flaky"))).scalar()
    return {
        "runs": db.session.query(func.count(TestRun.id)).scalar(),
        "passed": counts.get("passed", 0), "failed": counts.get("failed", 0), "skipped": counts.get("skipped", 0),
        "flaky": counts.get("flaky", 0),
        "pass_rate": round(100 * (counts.get("passed", 0) + counts.get("flaky", 0)) / executed, 1) if executed else None,
        "avg_duration_ms": round(avg) if avg else None,
        "pending": st.get("pending", 0), "confirmed_bugs": Bug.query.filter_by(source="automated").count(),
        "rejected": st.get("rejected", 0),
        "false_positive_rate": round(100 * st.get("rejected", 0) / reviewed, 1) if reviewed else None,
        "trend": {"days": days, "passed": [trend.get(d, {}).get("passed", 0) for d in days],
                  "failed": [trend.get(d, {}).get("failed", 0) for d in days]},
        "failure_prone": [{"name": n, "failures": c} for n, c in prone],
        "recurring": [{"id": c.id, "title": c.title, "n": c.occurrences, "status": c.status} for c in recurring],
        "categories": dict(db.session.query(TestResult.category, func.count(TestResult.id))
                           .filter(TestResult.status.in_(("failed", "flaky"))).group_by(TestResult.category).all()),
    }
