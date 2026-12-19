from sqlalchemy import func

from .. import db
from ..models import Bug
from .models import Finding, FindingOccurrence, WebsiteScan


def summary():
    scans = dict(db.session.query(WebsiteScan.status, func.count(WebsiteScan.id)).group_by(WebsiteScan.status).all())
    sev = dict(db.session.query(Finding.severity, func.count(Finding.id)).group_by(Finding.severity).all())
    cat = dict(db.session.query(Finding.category, func.count(Finding.id)).group_by(Finding.category).all())
    review = dict(db.session.query(Finding.review_status, func.count(Finding.id)).group_by(Finding.review_status).all())
    urls = db.session.query(FindingOccurrence.url, func.count(func.distinct(FindingOccurrence.finding_id))) \
        .group_by(FindingOccurrence.url).order_by(func.count(func.distinct(FindingOccurrence.finding_id)).desc()).limit(5).all()
    # new / recurring / no longer observed, measured against each site's latest completed scan
    latest = {}
    for s in WebsiteScan.query.filter_by(status="completed").order_by(WebsiteScan.id).all():
        latest[(s.project_id, s.origin)] = s.id
    new = rec = gone = 0
    for (pid, origin), sid in latest.items():
        for f in Finding.query.filter_by(project_id=pid, origin=origin).all():
            if f.last_seen_scan_id == sid:
                if f.first_seen_scan_id == sid:
                    new += 1
                else:
                    rec += 1
            elif f.review_status != "rejected":
                gone += 1
    linked_bugs = [f.bug for f in Finding.query.filter(Finding.bug_id.isnot(None)).all() if f.bug]
    return {
        "websites": db.session.query(func.count(func.distinct(WebsiteScan.origin))).scalar(),
        "completed": scans.get("completed", 0), "failed": scans.get("failed", 0), "cancelled": scans.get("cancelled", 0),
        "pages_discovered": db.session.query(func.coalesce(func.sum(WebsiteScan.pages_discovered), 0)).scalar(),
        "pages_scanned": db.session.query(func.coalesce(func.sum(WebsiteScan.pages_scanned), 0)).scalar(),
        "findings": sum(sev.values()), "by_severity": {k: sev.get(k, 0) for k in ("Critical", "High", "Medium", "Low", "Informational")},
        "by_category": cat, "unreviewed": review.get("pending", 0),
        "confirmed": review.get("confirmed", 0) + review.get("linked", 0), "rejected": review.get("rejected", 0),
        "repeated": Finding.query.filter(Finding.scans_seen > 1).count(),
        "new": new, "recurring": rec, "gone": gone,
        "top_urls": [{"url": u, "n": n} for u, n in urls],
        "remediated": sum(1 for b in linked_bugs if b.status in ("Resolved", "Closed")),
        "linked_open": sum(1 for b in linked_bugs if b.status not in ("Resolved", "Closed")),
        "trend": [{"id": s.id, "findings": s.findings_count, "origin": s.origin}
                  for s in WebsiteScan.query.filter_by(status="completed").order_by(WebsiteScan.id.desc()).limit(10).all()][::-1],
    }
