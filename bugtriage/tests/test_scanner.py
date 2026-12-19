"""End-to-end scanner tests against demo_site/ (planted defects). Needs Playwright + Chromium."""
import threading

import pytest
from werkzeug.serving import make_server

from app import create_app, db
from app.models import Bug, Project, User
from app.scanner import checks as C
from app.scanner import severity as S
from app.scanner.models import Finding, FindingAudit, FindingOccurrence, WebsiteScan
from demo_site.app import STATE, app as demo_app


def _chromium():
    try:
        from playwright.sync_api import sync_playwright

        with sync_playwright() as p:
            p.chromium.launch().close()
        return True
    except Exception:
        return False


needs_browser = pytest.mark.skipif(not _chromium(), reason="Playwright + Chromium not installed")


@pytest.fixture(scope="module")
def site():
    srv = make_server("127.0.0.1", 0, demo_app, threaded=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_port}"
    srv.shutdown()


@pytest.fixture(scope="module")
def app(tmp_path_factory):
    app = create_app({"TESTING": True, "SQLALCHEMY_DATABASE_URI": "sqlite://", "WTF_CSRF_ENABLED": False, "SCANNER_SYNC": True,
                      "SCANNER_ALLOW_PRIVATE_TARGETS": True, "SCANNER_DELAY_S": 0.0, "EVIDENCE_DIR": str(tmp_path_factory.mktemp("ev"))})
    with app.app_context():
        for name, role in [("Ann", "admin"), ("Tess", "tester"), ("Dev", "developer")]:
            u = User(name=name, email=f"{name.lower()}@x.com", role=role)
            u.set_password("password1")
            db.session.add(u)
        db.session.add(Project(name="Demo"))
        db.session.commit()
    return app


def login(client, who):
    client.post("/login", data={"email": f"{who}@x.com", "password": "password1"})


def post_scan(client, url, **kw):
    data = {"url": url, "project_id": 1, "profile": "comprehensive", "environment": "staging", "max_pages": 30, "max_depth": 3,
            "page_timeout_ms": 2500, "authorized": "on", **kw}
    return client.post("/scanner/scans", data=data)


@pytest.fixture(scope="module")
def first_scan(app, site):
    STATE["fix_banner"] = False
    client = app.test_client()
    login(client, "tess")
    r = post_scan(client, site + "/")
    assert r.status_code == 302, r.data[:300]
    return int(r.headers["Location"].rsplit("/", 1)[1])


class _F:
    def __init__(self, f, sid):
        self.id, self.check_id, self.title, self.category = f.id, f.check_id, f.title, f.category
        self.urls = {o.url for o in f.occurrences if o.scan_id == sid}


def findings_of(app, sid):
    with app.app_context():
        ids = {o.finding_id for o in FindingOccurrence.query.filter_by(scan_id=sid)}
        return {f.check_id + ":" + f.title: _F(f, sid) for f in Finding.query.filter(Finding.id.in_(ids))}, ids


# ------------------------------------------------------------- pure logic ----
def test_severity_engine_is_explained_and_never_criticalises_a_generic_error():
    a = S.assess("js_error", "direct", affected_pages=1, scanned_pages=10)
    assert a["severity"] == "Medium" and a["reasons"] and a["confidence"] == "Medium"
    spread = S.assess("js_error", "direct", reproduced=True, affected_pages=6, scanned_pages=10)
    assert spread["severity"] == "High" and spread["confidence"] == "High"         # raised, but never Critical
    assert S.assess("console_error", "heuristic", third_party=True)["severity"] == "Informational"
    assert S.assess("site_wide_failure", "direct", True, False, 5, 6, 3, system_wide=True)["severity"] == "High"   # not reproduced: capped
    assert S.assess("site_wide_failure", "direct", True, True, 5, 6, 3, system_wide=True)["severity"] == "Critical"
    assert S.assess("header_csp", "direct", True)["severity"] == "Low" and S.assess("page_5xx", "direct", True, True, 1, 10, 0)["severity"] == "Medium"


def test_secret_masking_and_mixed_content_logic():
    raws = C.scan_secrets('var k="AKIAIOSFODNN7EXAMPLE";', "https://x.com/c.js", "https://x.com/")
    assert raws and "AKIAIOSFODNN7EXAMPLE" not in str(raws[0].evidence) + raws[0].observed
    mixed = C.check_response("https://x.com/", {"url": "http://x.com/a.js", "status": 200, "type": "script", "method": "GET"}, True)
    assert mixed[0].check_id == "mixed_content_active"
    img = C.check_response("https://x.com/", {"url": "http://x.com/a.png", "status": 200, "type": "image", "method": "GET"}, True)
    assert img[0].check_id == "mixed_content_passive"
    assert not C.check_response("https://x.com/", {"url": "https://x.com/x.png", "status": 200, "type": "image"}, True)
    third = C.check_response("https://x.com/", {"url": "https://cdn.other.com/x.js", "status": 404, "type": "script", "method": "GET"}, False)
    assert third[0].check_id == "third_party_issue" and third[0].third_party


def test_blocked_targets_are_refused_with_clear_messages(app):
    client = app.test_client()
    login(client, "tess")
    with app.app_context():
        app.config["SCANNER_ALLOW_PRIVATE_TARGETS"] = False
    try:
        for url in ("http://127.0.0.1:5002/", "http://169.254.169.254/", "file:///etc/passwd", "http://2130706433/"):
            r = post_scan(client, url)
            assert r.status_code == 400 and b"scanned" in r.data or b"web address" in r.data or b"addresses" in r.data, url
        assert b"explicit permission" in post_scan(client, "http://example.com", authorized="").data
    finally:
        app.config["SCANNER_ALLOW_PRIVATE_TARGETS"] = True
    with app.app_context():
        assert WebsiteScan.query.count() == 0 or all(s.status != "running" for s in WebsiteScan.query)


# ------------------------------------------------------------- full scan ----
@needs_browser
def test_scan_finds_planted_defects_with_evidence(app, first_scan):
    with app.app_context():
        s = db.session.get(WebsiteScan, first_scan)
        assert s.status == "completed" and s.pages_scanned >= 8 and s.checks_failed > 0 and s.checks_skipped >= 1
    found, _ = findings_of(app, first_scan)
    ids = {k.split(":")[0] for k in found}
    for expected in ("page_4xx", "page_5xx", "page_timeout", "js_error", "resource_image", "form_constraint_inconsistent", "form_invalid_pattern",
                     "button_error", "exposed_secret", "header_csp", "cookie_flags", "a11y_serious"):
        assert expected in ids, f"missing {expected}; found {sorted(ids)}"
    with app.app_context():
        for f in Finding.query.all():
            assert f.severity in S.SEVERITIES and f.confidence in ("High", "Medium", "Low") and f.reasons
            assert f.review_status == "pending"                      # nothing is a confirmed bug yet
        assert Bug.query.count() == 0


@needs_browser
def test_expected_clean_pages_and_excluded_urls(app, first_scan):
    with app.app_context():
        urls = {p.url.split("/", 3)[-1].split("?")[0]: p for p in WebsiteScan.query.get(first_scan).pages}
        assert "logout" in urls and urls["logout"].status == "skipped" and "excluded" in urls["logout"].note
        assert urls["delete-account"].status == "skipped"           # never requested
        assert urls["members"].status == "skipped" and "authentication" in urls["members"].note
        s = WebsiteScan.query.get(first_scan)
        assert any("authentication" in l for l in s.limitation_list) and any("other websites" in l for l in s.limitation_list)
        assert any("Forms were never submitted" in l for l in s.limitation_list)
    found, _ = findings_of(app, first_scan)
    for key, f in found.items():
        if f.category in ("form", "runtime", "resource", "navigation", "accessibility"):
            assert not any(u.rstrip("/").endswith(("/about", "/contact")) for u in f.urls), (key, f.urls)


@needs_browser
def test_duplicate_findings_across_pages_group_into_one(app, first_scan):
    found, _ = findings_of(app, first_scan)
    banner = [f for k, f in found.items() if k.startswith("resource_image") and "banner-missing" in f.title]
    assert len(banner) == 1
    assert len(banner[0].urls) == 3
    with app.app_context():
        assert db.session.get(Finding, banner[0].id).occurrence_count == 3
    csp = [f for k, f in found.items() if k.startswith("header_csp")]
    assert len(csp) == 1


@needs_browser
def test_secret_is_masked_everywhere(app, first_scan):
    with app.app_context():
        blob = " ".join((o.evidence or "") for o in FindingOccurrence.query.all()) + " ".join((f.observed or "") + (f.description or "") for f in Finding.query.all())
        assert "AKIAIOSFODNN7EXAMPLE" not in blob and "AKIA****" in blob


@needs_browser
def test_read_only_scan_never_changed_the_site(first_scan):
    from demo_site.app import STATE as st  # delete-account raises if requested; logout would clear sessions
    assert st["fix_banner"] is False


@needs_browser
def test_review_confirm_creates_automated_bug_with_shared_priority(app, first_scan):
    client = app.test_client()
    login(client, "tess")
    with app.app_context():
        f = Finding.query.filter(Finding.check_id == "page_5xx").one()
        fid = f.id
    page = client.get(f"/scanner/findings/{fid}")
    assert page.status_code == 200 and b"Why this severity" in page.data and b"Confirm as a bug" in page.data
    from app.scanner.findings import bug_defaults

    with app.app_context():
        d = bug_defaults(db.session.get(Finding, fid))
    form = {"title": "Server error on /crash", "description": "Page returns 500", "steps": "Open /crash", "expected": "200", "actual": "500",
            "project_id": 1, "category": d["category"], "environment": "staging", "severity": d["severity"], "impact": d["impact"],
            "urgency": d["urgency"], "reproducibility": d["reproducibility"], "affected_users": 0}
    assert client.post(f"/scanner/findings/{fid}/confirm", data=form).status_code == 302
    with app.app_context():
        bug = Bug.query.one()
        assert bug.source == "automated" and bug.priority_score > 0 and bug.recommended_priority == bug.assess()["level"]
        f = db.session.get(Finding, fid)
        assert f.review_status == "confirmed" and f.bug_id == bug.id
        assert FindingAudit.query.filter_by(finding_id=fid, action="confirmed").count() == 1


@needs_browser
def test_reject_link_override_and_permissions(app, first_scan):
    tester, admin = app.test_client(), app.test_client()
    login(tester, "tess")
    login(admin, "ann")
    with app.app_context():
        a = Finding.query.filter(Finding.check_id == "header_csp").one().id
        b = Finding.query.filter(Finding.check_id == "header_nosniff").one().id
        c = Finding.query.filter(Finding.check_id == "js_error").one().id
    tester.post(f"/scanner/findings/{a}/reject", data={"reason": ""})
    with app.app_context():
        assert Finding.query.get(a).review_status == "pending"
    tester.post(f"/scanner/findings/{a}/reject", data={"reason": "Handled by our CDN"})
    tester.post(f"/scanner/findings/{b}/link", data={"bug_id": 1})
    assert tester.post(f"/scanner/findings/{c}/severity", data={"severity": "Low", "reason": "ok to ignore"}).status_code == 403
    admin.post(f"/scanner/findings/{c}/severity", data={"severity": "High", "reason": "Breaks the reports page for every user"})
    with app.app_context():
        assert Finding.query.get(a).review_status == "rejected" and Finding.query.get(b).bug_id == 1
        fc = Finding.query.get(c)
        assert fc.effective_severity == "High" and fc.severity != "High" or fc.severity == "High"
        au = FindingAudit.query.filter_by(finding_id=c, action="severity_override").one()
        assert "engine recommendation" in au.note and au.user_id is not None


@needs_browser
def test_second_scan_tracks_new_recurring_and_gone_without_duplicating(app, site, first_scan):
    STATE["fix_banner"] = True
    client = app.test_client()
    login(client, "tess")
    r = post_scan(client, site + "/")
    sid = int(r.headers["Location"].rsplit("/", 1)[1])
    STATE["fix_banner"] = False
    with app.app_context():
        assert WebsiteScan.query.get(sid).status == "completed"
        banner = Finding.query.filter(Finding.check_id == "resource_image", Finding.title.like("%banner-missing%")).one()
        assert banner.last_seen_scan_id == first_scan                  # fixed in scan 2 -> no longer observed
        csp = Finding.query.filter(Finding.check_id == "header_csp").one()
        assert csp.scans_seen == 2 and csp.review_status == "rejected"  # recurs, stays rejected, no new row
        assert Finding.query.filter(Finding.check_id == "header_csp").count() == 1
    html = client.get(f"/scanner/scans/{sid}").data
    assert b"no longer observed" in html and b"recurring" in html and b"banner-missing" in html
    assert client.get(f"/scanner/scans/{sid}/export.csv").data.startswith(b"finding_id")


@needs_browser
def test_authenticated_scan_reaches_members_area(app, site, monkeypatch):
    monkeypatch.setenv("DEMO_SITE_PASSWORD", "demo-pass")
    client = app.test_client()
    login(client, "tess")
    r = client.post("/scanner/scans", data={"url": site + "/", "project_id": 1, "profile": "quick", "environment": "staging", "max_pages": 12, "max_depth": 1,
                                            "page_timeout_ms": 2500, "authorized": "on", "login_url": site + "/login", "username": "demo",
                                            "password_env": "DEMO_SITE_PASSWORD", "username_selector": "#username", "password_selector": "#password",
                                            "submit_selector": "#submit"})
    sid = int(r.headers["Location"].rsplit("/", 1)[1])
    with app.app_context():
        s = WebsiteScan.query.get(sid)
        assert s.authenticated and "demo-pass" not in (s.auth_config or "")   # only the env-var NAME is stored, never the password
        members = [p for p in s.pages if p.url.endswith("/members")][0]
        assert members.status == "scanned" and members.http_status == 200


@needs_browser
def test_unreachable_target_fails_gracefully_and_cancel_flag(app):
    client = app.test_client()
    login(client, "tess")
    r = post_scan(client, "http://127.0.0.1:9/", profile="quick")
    sid = int(r.headers["Location"].rsplit("/", 1)[1])
    with app.app_context():
        s = WebsiteScan.query.get(sid)
        assert s.status in ("completed", "failed") and s.pages_scanned == 0
        assert s.findings_count == 0                                   # unreachable site is a limitation, not a bug
    assert client.get(f"/scanner/scans/{sid}").status_code == 200


@needs_browser
def test_pages_and_dashboard_render(app, first_scan):
    client = app.test_client()
    login(client, "ann")
    for url in ("/scanner/", f"/scanner/scans/{first_scan}", "/scanner/findings", "/scanner/findings?severity=Low&category=security",
                "/scanner/findings/1", "/dashboard", "/bugs/1"):
        assert client.get(url).status_code == 200, url
    dash = client.get("/dashboard").data
    assert b"Website scanner" in dash and b"Unreviewed findings are not counted as bugs" in dash
