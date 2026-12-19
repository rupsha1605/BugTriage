"""Measures the scanner against demo_site/, whose defects are known in advance.

IMPORTANT: this is a small, controlled benchmark written by the same author as the scanner. It shows the scanner
detects what it was designed to detect and how often it raises findings nobody planted. It does NOT estimate
accuracy on arbitrary real websites.   Run:  python evaluation/scanner_eval.py   (needs Playwright + Chromium)
"""
import os
import sys
import threading
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from werkzeug.serving import make_server  # noqa: E402

from app import create_app, db  # noqa: E402
from app.models import Project, User  # noqa: E402
from app.scanner.models import Finding, FindingOccurrence, WebsiteScan  # noqa: E402
from demo_site.app import app as demo  # noqa: E402

# (check_id, substring of the finding title) for every defect that really exists on the demo site
GROUND_TRUTH = [
    ("page_4xx", "/missing-page"), ("page_5xx", "/crash"), ("page_timeout", "/slow"), ("js_error", "reports failed to initialise"),
    ("resource_image", "banner-missing"), ("form_constraint_inconsistent", "age"), ("form_invalid_pattern", "code"),
    ("button_error", "Show tips"), ("exposed_secret", "AWS access key"), ("a11y_serious", "label"),
    ("header_csp", "Content-Security-Policy"), ("header_xfo", "X-Frame-Options"), ("header_nosniff", "X-Content-Type-Options"),
    ("header_referrer", "Referrer-Policy"), ("http_only_site", "unencrypted"), ("cookie_flags", "sessionid"),
]
# findings that describe something real on the demo site but were not on the planted list (judged by hand after reading the evidence)
REAL_UNPLANTED = [("a11y_minor", ""), ("placeholder_link", ""), ("form_no_submit", "")]


def main():
    srv = make_server("127.0.0.1", 0, demo, threaded=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    site = f"http://127.0.0.1:{srv.server_port}/"
    app = create_app({"SQLALCHEMY_DATABASE_URI": "sqlite://", "SCANNER_SYNC": True, "SCANNER_ALLOW_PRIVATE_TARGETS": True, "SCANNER_DELAY_S": 0,
                      "WTF_CSRF_ENABLED": False})
    with app.app_context():
        u = User(name="Eval", email="e@x.com", role="admin")
        u.set_password("x")
        db.session.add_all([u, Project(name="Eval")])
        db.session.commit()
        scan = WebsiteScan(project_id=1, created_by=1, target_url=site, origin=site.rstrip("/"), profile="comprehensive", max_pages=30, max_depth=3,
                           page_timeout_ms=2500, environment="staging")
        db.session.add(scan)
        db.session.commit()
        from app.scanner.engine import run_scan

        run_scan(app, scan.id)
        db.session.refresh(scan)
        ids = {o.finding_id for o in FindingOccurrence.query.filter_by(scan_id=scan.id)}
        found = Finding.query.filter(Finding.id.in_(ids)).all()
        matched, hit_truth, unmatched = set(), set(), []
        for f in found:
            hit = next((t for t in GROUND_TRUTH if t[0] == f.check_id and t[1].lower() in f.title.lower()), None)
            if hit:
                matched.add(f.id)
                hit_truth.add(hit)
            else:
                unmatched.append(f)
        planted_missed = [t for t in GROUND_TRUTH if t not in hit_truth]
        real_unplanted = [f for f in unmatched if any(f.check_id == c for c, _ in REAL_UNPLANTED)]
        false_pos = [f for f in unmatched if f not in real_unplanted]
        print(f"Scan: {scan.pages_scanned} pages scanned, {len(found)} distinct findings, status {scan.status}")
        print(f"Planted defects detected: {len(hit_truth)}/{len(GROUND_TRUTH)}  (recall {len(hit_truth) / len(GROUND_TRUTH):.0%})")
        for t in planted_missed:
            print("  MISSED:", t)
        tp = len(matched) + len(real_unplanted)
        print(f"Findings that were real: {tp}/{len(found)}  (precision {tp / len(found):.0%});  false positives: {len(false_pos)}")
        for f in false_pos:
            print("  FALSE POSITIVE?:", f.check_id, "|", f.title, "|", f.effective_severity, f.confidence)
        for f in real_unplanted:
            print("  real but unplanted (review):", f.check_id, "|", f.title)
        print("Severity of planted defects:", {f.check_id: f.effective_severity + "/" + f.confidence for f in found if f.id in matched})


if __name__ == "__main__":
    main()
