import json
import sqlite3
import threading

import pytest
from werkzeug.serving import make_server

from app import create_app, db
from app.automation import candidates as cand
from app.automation.models import BugCandidate, TestCase, TestResult, TestRun, TestSuite, TestTarget
from app.automation.runner import create_run, execute_run
from app.automation.safety import redact, valid_base_url
from app.automation.scenarios import SCENARIOS, Scenario, AssertionFailure
from app.automation.starter import create_demo_suite
from app.models import Bug, Project, User
from demo_target.app import app as demo_app


@pytest.fixture(scope="module")
def target_url():
    srv = make_server("127.0.0.1", 0, demo_app)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_port}"
    srv.shutdown()


@pytest.fixture()
def app(tmp_path):
    app = create_app({"TESTING": True, "SQLALCHEMY_DATABASE_URI": "sqlite://", "WTF_CSRF_ENABLED": False, "API_KEY": "k",
                      "AUTOMATION_SYNC": True, "EVIDENCE_DIR": str(tmp_path / "ev")})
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


def make_suite(app, url, retries=0, authorized=True):
    with app.app_context():
        t = TestTarget(project_id=1, name="Demo Shop", base_url=url, environment="local", authorized=authorized, retries=retries)
        db.session.add(t)
        db.session.commit()
        return create_demo_suite(t).id


def run_suite(app, sid, user_id=2, **kw):
    with app.app_context():
        suite = db.session.get(TestSuite, sid)
        run = create_run(suite, db.session.get(User, user_id), **kw)
        execute_run(app, run.id)
        return run.id


def test_demo_suite_finds_two_defects_and_two_candidates(app, target_url):
    sid = make_suite(app, target_url)
    rid = run_suite(app, sid)
    with app.app_context():
        run = db.session.get(TestRun, rid)
        assert (run.status, run.passed, run.failed, run.skipped) == ("completed", 5, 2, 0)  # the 2 browser tests are disabled, so they are not run
        assert BugCandidate.query.count() == 2 and Bug.query.count() == 0   # failures are NOT confirmed bugs
        failed = TestResult.query.filter_by(status="failed").all()
        assert all(r.category == "functional" and r.steps_list and r.error_message for r in failed)


def test_repeat_failures_link_to_same_candidate(app, target_url):
    sid = make_suite(app, target_url)
    run_suite(app, sid)
    run_suite(app, sid)
    with app.app_context():
        assert BugCandidate.query.count() == 2
        assert {c.occurrences for c in BugCandidate.query.all()} == {2}
        assert TestResult.query.filter(TestResult.candidate_id.isnot(None)).count() == 4  # each run stays traceable


def test_environment_failure_creates_no_candidate(app):
    sid = make_suite(app, "http://127.0.0.1:9")  # nothing listens here
    rid = run_suite(app, sid)
    with app.app_context():
        assert BugCandidate.query.count() == 0
        cats = {r.category for r in TestResult.query.filter_by(status="failed")}
        assert cats == {"environment"}


def test_configuration_error_creates_no_candidate(app, target_url):
    with app.app_context():
        t = TestTarget(project_id=1, name="T", base_url=target_url, environment="local", authorized=True, retries=0)
        s = TestSuite(target=t, name="S")
        s.cases.append(TestCase(name="Missing path", scenario="http_flow", params=json.dumps({"requests": [{"method": "GET"}]})))
        db.session.add(t)
        db.session.commit()
        sid = s.id
    run_suite(app, sid)
    with app.app_context():
        r = TestResult.query.one()
        assert r.status == "failed" and r.category == "configuration" and BugCandidate.query.count() == 0


def test_flaky_test_is_not_a_defect(app, target_url, monkeypatch):
    calls = {"n": 0}

    def flaky(c, p, steps):
        calls["n"] += 1
        if calls["n"] == 1:
            raise AssertionFailure("first attempt fails")

    monkeypatch.setitem(SCENARIOS, "t_flaky", Scenario("http", flaky, "flaky", {}))
    with app.app_context():
        t = TestTarget(project_id=1, name="T", base_url=target_url, environment="local", authorized=True, retries=1)
        s = TestSuite(target=t, name="S")
        s.cases.append(TestCase(name="Flaky", scenario="t_flaky", params="{}"))
        db.session.add(t)
        db.session.commit()
        sid = s.id
    run_suite(app, sid)
    with app.app_context():
        r = TestResult.query.one()
        assert (r.status, r.category, r.attempts) == ("flaky", "flaky", 2) and BugCandidate.query.count() == 0


def test_unauthorized_target_cannot_run(app, target_url):
    sid = make_suite(app, target_url, authorized=False)
    with app.app_context(), pytest.raises(Exception, match="authorized"):
        create_run(db.session.get(TestSuite, sid), db.session.get(User, 2))


def test_confirm_uses_shared_priority_engine_and_links_results(app, target_url):
    sid = make_suite(app, target_url)
    run_suite(app, sid)
    client = app.test_client()
    login(client, "tess")
    with app.app_context():
        c = BugCandidate.query.filter(BugCandidate.title.like("%Bad password%")).one()
        cid, form = c.id, {"title": c.title, "description": c.description, "steps": c.steps, "expected": c.expected or "", "actual": c.actual or "",
                           "project_id": 1, "category": c.category, "environment": c.environment, "severity": 4, "impact": 4,
                           "urgency": 3, "reproducibility": 5, "affected_users": 0}
    r = client.post(f"/automation/candidates/{cid}/confirm", data=form)
    assert r.status_code == 302
    with app.app_context():
        bug = Bug.query.one()
        assert bug.source == "automated" and bug.priority_score > 0 and bug.recommended_priority == bug.assess()["level"]
        assert BugCandidate.query.get(cid).status == "confirmed"
        assert TestResult.query.filter_by(bug_id=bug.id).count() == 1


def test_reject_needs_reason_and_suppresses_new_candidates(app, target_url):
    sid = make_suite(app, target_url)
    run_suite(app, sid)
    client = app.test_client()
    login(client, "tess")
    client.post("/automation/candidates/1/reject", data={"reason": ""})
    with app.app_context():
        assert BugCandidate.query.get(1).status == "pending"
    client.post("/automation/candidates/1/reject", data={"reason": "Known test data problem"})
    run_suite(app, sid)
    with app.app_context():
        c = BugCandidate.query.get(1)
        assert c.status == "rejected" and c.occurrences == 2 and BugCandidate.query.count() == 2


def test_link_to_existing_bug_and_retest_links_back(app, target_url):
    sid = make_suite(app, target_url)
    run_suite(app, sid)
    client = app.test_client()
    login(client, "ann")
    with app.app_context():
        b = Bug(project_id=1, title="Search 500", description="Search crashes on a word", severity=3, impact=3, urgency=3,
                reproducibility=3, reporter_id=1, status="Resolved")
        b.recalculate()
        db.session.add(b)
        db.session.commit()
        cid = BugCandidate.query.filter(BugCandidate.title.like("%broken%")).one().id
    client.post(f"/automation/candidates/{cid}/link", data={"bug_id": 1})
    r = client.post("/automation/bugs/1/retest")   # re-runs the suite, results link to bug 1 when the case matches
    assert r.status_code == 302
    with app.app_context():
        res = TestResult.query.filter_by(bug_id=1).order_by(TestResult.id).all()
        assert len(res) == 2 and res[-1].status == "failed"             # still failing: stays linked to the same bug
        assert BugCandidate.query.get(cid).status == "linked"
        assert Bug.query.get(1).status == "Resolved"                    # never auto-reopened: a person decides
    page = client.get("/bugs/1").data
    assert b"Automated detection" in page and b"Consider reopening" in page


def test_roles_and_validation(app):
    client = app.test_client()
    login(client, "tess")
    assert client.post("/automation/targets/new", data={}).status_code == 403
    client.get("/logout")
    client2 = app.test_client()
    login(client2, "ann")
    bad = client2.post("/automation/targets/new", data={"name": "x", "base_url": "ftp://nope", "environment": "local", "project_id": 1,
                                                       "timeout_ms": 15000, "retries": 1})
    assert bad.status_code == 400 and b"Confirm that you own" in bad.data
    ok = client2.post("/automation/targets/new", data={"name": "Local app", "base_url": "http://127.0.0.1:5001", "environment": "local",
                                                      "project_id": 1, "timeout_ms": 15000, "retries": 1, "authorized": "on"})
    assert ok.status_code == 302


def test_pages_render_and_dashboard_has_automation_metrics(app, target_url):
    sid = make_suite(app, target_url)
    run_suite(app, sid)
    client = app.test_client()
    login(client, "ann")
    for url in ["/automation/", "/automation/runs", "/automation/runs/1", "/automation/results/1", f"/automation/suites/{sid}",
                "/automation/candidates", "/automation/candidates/1", f"/automation/suites/{sid}/cases/new", "/bugs/?source=automated"]:
        assert client.get(url).status_code == 200, url
    dash = client.get("/dashboard").data
    assert b"Automated testing (Mode B)" in dash and b'"passed": 5' in dash


def test_redaction_and_url_validation():
    assert "s3cret" not in redact("login failed password=s3cret Authorization: Bearer abc.def.ghi")
    assert not valid_base_url("http://user:pw@host") and not valid_base_url("javascript:alert(1)") and valid_base_url("http://localhost:5001")
    assert cand.fingerprint(1, "functional", "HTTP 500 at /x/123") == cand.fingerprint(1, "functional", "HTTP 500 at /x/456")


def test_old_database_is_upgraded_without_losing_data(tmp_path):
    uri = f"sqlite:///{tmp_path / 'old.db'}"
    app = create_app({"SQLALCHEMY_DATABASE_URI": uri})
    with app.app_context():
        db.session.add_all([Project(name="P"), User(name="U", email="u@x.com", password_hash="x", role="admin")])
        db.session.flush()
        db.session.add(Bug(project_id=1, title="Old bug", description="Existing record", severity=3, impact=3, urgency=3, reproducibility=3, reporter_id=1))
        db.session.commit()
        db.session.remove()
        db.engine.dispose()
    con = sqlite3.connect(tmp_path / "old.db")
    con.execute("DROP INDEX ix_bugs_source")
    con.execute("ALTER TABLE bugs DROP COLUMN source")   # simulate a pre-Mode-B database
    con.execute("DROP TABLE test_results"); con.execute("DROP TABLE bug_candidates")
    con.commit(); con.close()
    app2 = create_app({"SQLALCHEMY_DATABASE_URI": uri})
    with app2.app_context():
        b = Bug.query.one()
        assert b.title == "Old bug" and b.source == "manual"
        assert BugCandidate.query.count() == 0


def _chromium_available():
    try:
        from playwright.sync_api import sync_playwright

        with sync_playwright() as p:
            p.chromium.launch().close()
        return True
    except Exception:
        return False


@pytest.mark.skipif(not _chromium_available(), reason="Playwright + Chromium not installed")
def test_browser_scenarios_with_screenshot_evidence(app, target_url, monkeypatch, tmp_path):
    monkeypatch.setenv("DEMO_PASSWORD", "demo-pass")
    login_params = {"login_path": "/login", "username": "demo", "username_selector": "#username",
                    "password_selector": "#password", "submit_selector": "#submit"}
    cases = [
        ("Home loads", "page_loads", {"path": "/", "expect_text": "Welcome to Demo Shop"}),
        ("Login/logout", "login_logout", {**login_params, "password_env": "DEMO_PASSWORD", "success_selector": "#welcome",
                                          "logout_selector": "#logout", "after_logout_selector": "#username"}),
        ("Anonymous blocked", "protected_redirect", {"path": "/account", "expect_url_contains": "/login"}),
        ("Search", "search_filter", {"path": "/search", "input_selector": "#q", "query": "lamp", "expect_text": "Desk lamp"}),
        ("Bad login shows error", "invalid_login", {**login_params, "expect_text": "Invalid username or password"}),  # deliberate demo bug
        ("Wrong expectation", "element_visible", {"path": "/", "selectors": ["#does-not-exist"]}),
    ]
    with app.app_context():
        t = TestTarget(project_id=1, name="Browser", base_url=target_url, environment="local", authorized=True, retries=0, timeout_ms=3000)
        s = TestSuite(target=t, name="Browser suite")
        for i, (n, sc, p) in enumerate(cases):
            s.cases.append(TestCase(name=n, scenario=sc, params=json.dumps(p), position=i))
        db.session.add(t)
        db.session.commit()
        sid = s.id
    rid = run_suite(app, sid)
    with app.app_context():
        run = db.session.get(TestRun, rid)
        by = {r.case_name: r for r in run.results}
        assert run.browser.startswith("chromium")
        assert [by[n].status for n in ("Home loads", "Login/logout", "Anonymous blocked", "Search")] == ["passed"] * 4
        bad = by["Bad login shows error"]
        assert bad.status == "failed" and bad.screenshot_path and (tmp_path / "ev" / bad.screenshot_path).exists()
        assert bad.candidate_id and bad.page_url.endswith("/login")
        assert by["Wrong expectation"].status == "failed" and by["Wrong expectation"].candidate_id
