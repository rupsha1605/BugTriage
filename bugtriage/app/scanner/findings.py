"""Recording, de-duplicating, scoring, comparing and bug-converting scan findings."""
import hashlib
import json
import re
from datetime import datetime

from .. import db
from ..automation.safety import redact
from . import severity as sev
from .models import Finding, FindingAudit, FindingOccurrence, WebsiteScan


def fingerprint(check_id, key):
    norm = re.sub(r"\s+", " ", str(key).lower()).strip()
    return hashlib.sha1(f"{check_id}|{norm}".encode()).hexdigest()


def _clean(obj):
    if isinstance(obj, str):
        return redact(obj, 600)
    if isinstance(obj, dict):
        return {k: _clean(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_clean(v) for v in obj[:25]]
    return obj


class ScanState:
    def __init__(self, scan):
        self.scan, self.touched, self.seen_occ = scan, {}, set()
        self.raw_by_finding = {}


def record(state, raw, page_row, importance=0):
    scan = state.scan
    fp = fingerprint(raw.check_id, raw.key)
    f = Finding.query.filter_by(project_id=scan.project_id, origin=scan.origin, fingerprint=fp).first()
    meta = {"strength": raw.strength, "deterministic": raw.deterministic, "security": raw.security, "third_party": raw.third_party}
    if f is None:
        f = Finding(project_id=scan.project_id, origin=scan.origin, fingerprint=fp, check_id=raw.check_id, category=raw.category, scans_seen=0,
                    title=raw.title[:250], first_seen_scan_id=scan.id, occurrence_count=0)
        db.session.add(f)
    db.session.flush()
    if f.id not in state.touched:
        f.scans_seen = (f.scans_seen or 0) + 1
    f.description, f.expected, f.observed = raw.description, raw.expected, raw.observed
    f.steps, f.remediation, f.meta = json.dumps(raw.steps), raw.remediation, json.dumps(meta)
    f.needs_review = raw.needs_review
    f.last_seen_scan_id, f.last_seen_at = scan.id, datetime.utcnow()
    t = state.touched.setdefault(f.id, {"urls": set(), "importance": 0, "reproduced": False, "raw": raw})
    t["importance"] = max(t["importance"], importance)
    t["reproduced"] = t["reproduced"] or raw.reproduced
    key = (f.id, raw.url)
    if key not in state.seen_occ:
        state.seen_occ.add(key)
        t["urls"].add(raw.url)
        ev = _clean({**raw.evidence, "reproduced": raw.reproduced})
        db.session.add(FindingOccurrence(finding_id=f.id, scan_id=scan.id, page_id=page_row.id if page_row else None,
                                         url=raw.url[:1000], evidence=json.dumps(ev)))
        f.occurrence_count += 1
    return f


def finalize(state, scanned_pages, system_wide=False):
    """Compute severity and confidence once the whole scan is known (affected-page counts need the full picture)."""
    for fid, t in state.touched.items():
        f = db.session.get(Finding, fid)
        m = f.meta_data
        a = sev.assess(f.check_id, m.get("strength", "direct"), m.get("deterministic", False), t["reproduced"], len(t["urls"]),
                       scanned_pages, t["importance"], m.get("third_party", False), system_wide)
        f.severity, f.confidence, f.severity_reasons = a["severity"], a["confidence"], json.dumps(a["reasons"])
        if f.review_status == "rejected":
            pass  # rejected findings keep recurring in the data but stay rejected
    state.scan.findings_count = len(state.touched)
    db.session.commit()


def audit(finding, user, action, old=None, new=None, note=None):
    db.session.add(FindingAudit(finding_id=finding.id, user_id=user.id if user else None, action=action,
                                old_value=None if old is None else str(old)[:200], new_value=None if new is None else str(new)[:200], note=note))


def compare(scan):
    """new / recurring / no longer observed, relative to the previous completed scan of the same site."""
    prev = WebsiteScan.query.filter(WebsiteScan.origin == scan.origin, WebsiteScan.project_id == scan.project_id,
                                    WebsiteScan.id < scan.id, WebsiteScan.status == "completed").order_by(WebsiteScan.id.desc()).first()
    cur_ids = {r[0] for r in db.session.query(FindingOccurrence.finding_id).filter_by(scan_id=scan.id).distinct()}
    cur = Finding.query.filter(Finding.id.in_(cur_ids)).all() if cur_ids else []
    out = {"previous": prev, "new": [f for f in cur if f.first_seen_scan_id == scan.id],
           "recurring": [f for f in cur if f.first_seen_scan_id != scan.id], "gone": [],
           "comparable": bool(prev) and prev.profile == scan.profile}
    if prev:
        prev_ids = {r[0] for r in db.session.query(FindingOccurrence.finding_id).filter_by(scan_id=prev.id).distinct()}
        gone = prev_ids - cur_ids
        out["gone"] = Finding.query.filter(Finding.id.in_(gone)).all() if gone else []
    return out


def state_in_scan(f, scan_id):
    return "new" if f.first_seen_scan_id == scan_id else "recurring"


def bug_defaults(f):
    """Pre-filled Mode A bug fields. Priority is NOT set here: Mode A's engine computes it from these inputs."""
    sv = sev.BUG_SEVERITY[f.effective_severity]
    pages = len({o.url for o in f.occurrences})
    impact = 4 if pages >= 3 else 3 if f.effective_severity in ("Critical", "High", "Medium") else 2
    repro = {"High": 5, "Medium": 4, "Low": 2}[f.confidence]
    category = "security" if f.check_id == "exposed_secret" and f.confidence == "High" else "ui" if f.category in ("accessibility", "ui") else "functional"
    return {"severity": sv, "impact": impact, "urgency": 3, "reproducibility": repro, "category": category,
            "affected_users": 0, "pages": pages}
