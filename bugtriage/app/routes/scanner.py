import csv
import io
import json
from datetime import datetime

from flask import Blueprint, Response, abort, current_app, flash, jsonify, redirect, render_template, request, send_from_directory, url_for
from flask_login import current_user, login_required

from .. import db
from ..automation import candidates as cand_svc
from ..automation.runner import evidence_dir
from ..models import Bug, Project, log_change
from ..scanner import findings as F
from ..scanner.engine import CHECKS, start_scan
from ..scanner.models import Finding, FindingOccurrence, ScannedPage, WebsiteScan
from ..scanner.netsafety import UnsafeTarget, origin_of, validate_target
from ..scanner.severity import SEVERITIES
from ..utils import roles_required, to_int
from .bugs import parse

bp = Blueprint("scanner", __name__, url_prefix="/scanner")
START = ("admin", "manager", "tester", "developer")
REVIEW = ("admin", "manager", "tester")
AUTH_KEYS = ("login_url", "username_selector", "password_selector", "submit_selector", "username", "password_env")


def _parse_scan(f):
    e, d = {}, {}
    cfg = current_app.config
    d["project_id"] = to_int(f.get("project_id"), 1, 10**9)
    if d["project_id"] is None or not db.session.get(Project, d["project_id"]):
        e["project_id"] = "Choose a project."
    d["profile"] = f.get("profile", "quick")
    if d["profile"] not in ("quick", "comprehensive"):
        e["profile"] = "Choose Quick or Comprehensive."
    d["environment"] = f.get("environment", "production")
    if d["environment"] not in ("production", "staging", "dev"):
        e["environment"] = "Choose an environment."
    default_pages = 10 if d["profile"] == "quick" else 30
    d["max_pages"] = to_int(f.get("max_pages") or default_pages, 1, int(cfg.get("SCANNER_HARD_MAX_PAGES", 100)))
    d["max_depth"] = to_int(f.get("max_depth") or (2 if d["profile"] == "quick" else 3), 0, 5)
    d["page_timeout_ms"] = to_int(f.get("page_timeout_ms") or 15000, 2000, 60000)
    for k, msg in (("max_pages", "Maximum pages must be 1 to 100."), ("max_depth", "Crawl depth must be 0 to 5."),
                   ("page_timeout_ms", "Timeout must be 2000 to 60000 ms.")):
        if d[k] is None:
            e[k] = msg
    if f.get("authorized") != "on":
        e["authorized"] = "Confirm that you own this website or have explicit permission to test it."
    try:
        d["target_url"], host = validate_target(f.get("url", ""), bool(cfg.get("SCANNER_ALLOW_PRIVATE_TARGETS")), cfg.get("SCANNER_ALLOWED_HOSTS"))
        d["origin"] = origin_of(d["target_url"])
    except UnsafeTarget as ex:
        e["url"] = str(ex)
    auth = {k: f.get(k, "").strip() for k in AUTH_KEYS}
    if any(auth.values()):
        if not all(auth.values()):
            e["auth"] = "To scan behind a login, fill in every authentication field (the password itself is never entered here: name an environment variable)."
        else:
            d["auth_config"] = json.dumps(auth)
    return d, e


@bp.route("/")
@login_required
def index():
    return render_template("scanner/index.html", scans=WebsiteScan.query.order_by(WebsiteScan.id.desc()).limit(25).all(),
                           projects=Project.query.all(), errors={}, v={})


@bp.route("/scans", methods=["POST"])
@roles_required(*START)
def start():
    d, e = _parse_scan(request.form)
    running = WebsiteScan.query.filter(WebsiteScan.status.in_(("queued", "running"))).all()
    if not e and (len(running) >= int(current_app.config.get("SCANNER_MAX_CONCURRENT", 2)) or
                  any(s.created_by == current_user.id for s in running)):
        e["url"] = "A scan is already running. Wait for it to finish or cancel it first."
    if e:
        return render_template("scanner/index.html", scans=WebsiteScan.query.order_by(WebsiteScan.id.desc()).limit(25).all(),
                               projects=Project.query.all(), errors=e, v=request.form), 400
    scan = WebsiteScan(created_by=current_user.id, authorized_at=datetime.utcnow(), **d)
    db.session.add(scan)
    db.session.commit()
    start_scan(scan)
    return redirect(url_for("scanner.scan", sid=scan.id))


@bp.route("/scans/<int:sid>")
@login_required
def scan(sid):
    s = db.get_or_404(WebsiteScan, sid)
    occ = {r[0]: r[1] for r in db.session.query(FindingOccurrence.finding_id, db.func.count(db.func.distinct(FindingOccurrence.url)))
           .filter_by(scan_id=sid).group_by(FindingOccurrence.finding_id).all()}
    fs = Finding.query.filter(Finding.id.in_(list(occ))).all() if occ else []
    fs.sort(key=lambda f: (SEVERITIES.index(f.effective_severity), -occ[f.id]))
    counts = {k: sum(1 for f in fs if f.effective_severity == k) for k in SEVERITIES}
    cmp_ = F.compare(s) if s.status in ("completed", "cancelled") else None
    return render_template("scanner/scan.html", s=s, findings=fs, occ=occ, counts=counts, cmp=cmp_, checks=CHECKS,
                           states={f.id: F.state_in_scan(f, sid) for f in fs}, projects=Project.query.all())


@bp.route("/scans/<int:sid>/status")
@login_required
def status(sid):
    s = db.get_or_404(WebsiteScan, sid)
    return jsonify(status=s.status, discovered=s.pages_discovered, scanned=s.pages_scanned, max_pages=s.max_pages, passed=s.checks_passed,
                   failed=s.checks_failed, skipped=s.checks_skipped, findings=s.findings_count, error=s.error_detail)


@bp.route("/scans/<int:sid>/cancel", methods=["POST"])
@roles_required(*START)
def cancel(sid):
    s = db.get_or_404(WebsiteScan, sid)
    if current_user.role not in ("admin", "manager") and s.created_by != current_user.id:
        abort(403)
    if s.active:
        s.cancel_requested = True
        db.session.commit()
        flash("Cancel requested. The scan stops after the current page.", "success")
    return redirect(url_for("scanner.scan", sid=sid))


@bp.route("/scans/<int:sid>/rescan", methods=["POST"])
@roles_required(*START)
def rescan(sid):
    old = db.get_or_404(WebsiteScan, sid)
    form = {"url": old.target_url, "project_id": old.project_id, "profile": old.profile, "environment": old.environment,
            "max_pages": old.max_pages, "max_depth": old.max_depth, "page_timeout_ms": old.page_timeout_ms,
            "authorized": request.form.get("authorized"), **(json.loads(old.auth_config) if old.auth_config else {})}
    d, e = _parse_scan(form)
    if e:
        flash(" ".join(e.values()), "danger")
        return redirect(url_for("scanner.scan", sid=sid))
    scan = WebsiteScan(created_by=current_user.id, authorized_at=datetime.utcnow(), **d)
    db.session.add(scan)
    db.session.commit()
    start_scan(scan)
    return redirect(url_for("scanner.scan", sid=scan.id))


def _safe_cell(v):
    v = "" if v is None else str(v)
    return "'" + v if v[:1] in ("=", "+", "-", "@", "\t", "\r") else v   # blocks spreadsheet formula injection


@bp.route("/scans/<int:sid>/export.csv")
@login_required
def export(sid):
    s = db.get_or_404(WebsiteScan, sid)
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["finding_id", "severity", "confidence", "category", "check", "title", "affected_pages", "affected_urls", "expected", "observed",
                "severity_reason", "remediation", "review_status", "bug_id", "needs_review", "first_seen_scan", "scan_id", "target", "scanned_at"])
    ids = [r[0] for r in db.session.query(FindingOccurrence.finding_id).filter_by(scan_id=sid).distinct()]
    for f in Finding.query.filter(Finding.id.in_(ids)).all() if ids else []:
        urls = sorted({o.url for o in f.occurrences if o.scan_id == sid})
        w.writerow([_safe_cell(x) for x in [f.id, f.effective_severity, f.confidence, f.category, f.check_id, f.title, len(urls), " | ".join(urls[:20]),
                                            f.expected, f.observed, " ".join(f.reasons), f.remediation, f.review_status, f.bug_id or "",
                                            f.needs_review, f.first_seen_scan_id, sid, s.target_url, s.started_at]])
    return Response(buf.getvalue(), mimetype="text/csv", headers={"Content-Disposition": f"attachment; filename=scan-{sid}-report.csv"})


@bp.route("/pages/<int:pid>/screenshot")
@login_required
def screenshot(pid):
    p = db.get_or_404(ScannedPage, pid)
    if not p.screenshot_path:
        abort(404)
    return send_from_directory(evidence_dir(), p.screenshot_path)


@bp.route("/findings")
@login_required
def findings():
    q = Finding.query
    a = request.args
    for col in ("origin", "category", "confidence", "review_status"):
        if a.get(col):
            q = q.filter(getattr(Finding, col) == a[col])
    if a.get("severity"):
        q = q.filter(db.func.coalesce(Finding.severity_override, Finding.severity) == a["severity"])
    for k, op in (("date_from", ">="), ("date_to", "<=")):
        try:
            dt = datetime.strptime(a.get(k, ""), "%Y-%m-%d")
            q = q.filter(Finding.last_seen_at >= dt if op == ">=" else Finding.last_seen_at < dt.replace(hour=23, minute=59, second=59))
        except ValueError:
            pass
    rows = q.order_by(Finding.last_seen_at.desc()).limit(300).all()
    if a.get("bug_status"):
        rows = [f for f in rows if f.bug and f.bug.status == a["bug_status"]]
    rows.sort(key=lambda f: SEVERITIES.index(f.effective_severity))
    origins = [r[0] for r in db.session.query(Finding.origin).distinct()]
    cats = [r[0] for r in db.session.query(Finding.category).distinct()]
    return render_template("scanner/findings.html", rows=rows, args=a, origins=origins, cats=cats, severities=SEVERITIES)


@bp.route("/findings/<int:fid>")
@login_required
def finding(fid):
    f = db.get_or_404(Finding, fid)
    text = f"{f.title}. {f.description or ''} {f.observed or ''}"
    dups = [d for d in cand_svc.find_duplicates(text, f.title) if d["id"] != f.bug_id]
    last = f.last_seen_scan_id
    occ = [o for o in f.occurrences if o.scan_id == last]
    pages_ok = {o.url for o in occ}
    return render_template("scanner/finding.html", f=f, occ=occ[:25], dups=dups, defaults=F.bug_defaults(f), errors={}, v={},
                           projects=Project.query.all(), severities=SEVERITIES, pages=len(pages_ok),
                           history=sorted({o.scan_id for o in f.occurrences}), env=db.session.get(WebsiteScan, last).environment if last else "production")


@bp.route("/findings/<int:fid>/confirm", methods=["POST"])
@roles_required(*REVIEW)
def confirm(fid):
    f = db.get_or_404(Finding, fid)
    if f.review_status != "pending":
        flash("This finding has already been reviewed.", "warning")
        return redirect(url_for("scanner.finding", fid=fid))
    d, e = parse(request.form)
    if e:
        flash(" ".join(e.values()), "danger")
        return redirect(url_for("scanner.finding", fid=fid))
    bug = Bug(reporter_id=current_user.id, source="automated", **d)
    bug.recalculate()
    db.session.add(bug)
    db.session.flush()
    log_change(bug, current_user, "created", None, f"confirmed from website-scan finding #{f.id} ({f.effective_severity}, {f.confidence} confidence)")
    f.review_status, f.bug_id, f.reviewed_by, f.reviewed_at = "confirmed", bug.id, current_user.id, datetime.utcnow()
    F.audit(f, current_user, "confirmed", "pending", "confirmed", f"bug #{bug.id}")
    db.session.commit()
    flash(f"Confirmed as bug #{bug.id}. Priority was calculated by the shared prioritization engine.", "success")
    return redirect(url_for("bugs.detail", bug_id=bug.id))


@bp.route("/findings/<int:fid>/reject", methods=["POST"])
@roles_required(*REVIEW)
def reject(fid):
    f = db.get_or_404(Finding, fid)
    reason = request.form.get("reason", "").strip()
    if f.review_status != "pending" or len(reason) < 5:
        flash("Give a reason of at least 5 characters for a pending finding.", "danger")
    else:
        f.review_status, f.review_reason, f.reviewed_by, f.reviewed_at = "rejected", reason, current_user.id, datetime.utcnow()
        F.audit(f, current_user, "rejected", "pending", "rejected", reason)
        db.session.commit()
        flash("Marked as a false positive. Later scans will keep recording occurrences but will not ask for review again.", "success")
    return redirect(url_for("scanner.finding", fid=fid))


@bp.route("/findings/<int:fid>/link", methods=["POST"])
@roles_required(*REVIEW)
def link(fid):
    f = db.get_or_404(Finding, fid)
    bug = db.session.get(Bug, request.form.get("bug_id", type=int) or 0)
    if f.review_status != "pending" or not bug:
        flash("Enter the ID of an existing bug for a pending finding.", "danger")
        return redirect(url_for("scanner.finding", fid=fid))
    f.review_status, f.bug_id, f.reviewed_by, f.reviewed_at = "linked", bug.id, current_user.id, datetime.utcnow()
    F.audit(f, current_user, "linked", "pending", "linked", f"bug #{bug.id}")
    log_change(bug, current_user, "scan_finding", None, f"finding #{f.id} linked ({f.occurrence_count} occurrence(s))")
    db.session.commit()
    flash(f"Linked to bug #{bug.id}. Every occurrence stays recorded.", "success")
    return redirect(url_for("bugs.detail", bug_id=bug.id))


@bp.route("/findings/<int:fid>/severity", methods=["POST"])
@roles_required("admin", "manager")
def override(fid):
    f = db.get_or_404(Finding, fid)
    new, reason = request.form.get("severity") or None, request.form.get("reason", "").strip()
    if (new and new not in SEVERITIES) or len(reason) < 5:
        flash("Pick a valid severity (or clear) and give a reason of at least 5 characters.", "danger")
    else:
        F.audit(f, current_user, "severity_override", f.effective_severity, new or f.severity, f"{reason} (engine recommendation: {f.severity})")
        f.severity_override, f.override_reason = new, reason if new else None
        db.session.commit()
        flash("Severity override recorded in the audit history." if new else "Severity override cleared.", "success")
    return redirect(url_for("scanner.finding", fid=fid))
