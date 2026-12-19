"""Executes a suite: runs each case with retries, classifies the outcome, collects evidence,
and hands qualifying failures to candidates.process_failure."""
import json
import os
import platform
import threading
import time
import traceback
from datetime import datetime

from flask import current_app

from .. import db
from . import candidates
from .models import TestCase, TestResult, TestRun, jload
from .safety import redact
from .scenarios import SCENARIOS, BrowserCtx, ConfigError, HttpClient, ScenarioError


class RunError(Exception):
    pass


def evidence_dir():
    return current_app.config.get("EVIDENCE_DIR") or os.path.join(current_app.instance_path, "evidence")


def create_run(suite, user, case=None, retest_bug_id=None):
    t = suite.target
    if not t.authorized:
        raise RunError("This target is not marked as one you own or are authorized to test.")
    if not suite.enabled:
        raise RunError("This suite is disabled.")
    if TestRun.query.filter(TestRun.suite_id == suite.id, TestRun.status.in_(("queued", "running"))).first():
        raise RunError("A run for this suite is already in progress.")
    run = TestRun(suite_id=suite.id, case_id=case.id if case else None, started_by=user.id if user else None,
                  retest_bug_id=retest_bug_id, status="queued", environment=t.environment, base_url=t.base_url)
    db.session.add(run)
    db.session.commit()
    return run


def start_run(run):
    app = current_app._get_current_object()
    if app.config.get("AUTOMATION_SYNC"):
        execute_run(app, run.id)
    else:
        threading.Thread(target=execute_run, args=(app, run.id), daemon=True).start()


def execute_run(app, run_id):
    with app.app_context():
        try:
            _execute(db.session.get(TestRun, run_id))
        except Exception as e:  # never leave a run stuck in "running"
            db.session.rollback()
            run = db.session.get(TestRun, run_id)
            run.status, run.finished_at = "error", datetime.utcnow()
            run.error_detail = redact(f"{type(e).__name__}: {e}", 1000)
            db.session.commit()


def _execute(run):
    target = run.suite.target
    cases = [run.case] if run.case_id else [c for c in run.suite.cases if c.enabled]
    cases = [c for c in cases if c is not None]
    run.status, run.started_at, run.total = "running", datetime.utcnow(), len(cases)
    run.platform = platform.platform()
    db.session.commit()

    pw = browser = None
    browser_error = None
    if any(SCENARIOS.get(c.scenario) and SCENARIOS[c.scenario].kind == "browser" for c in cases):
        try:
            from playwright.sync_api import sync_playwright

            pw = sync_playwright().start()
            browser = pw.chromium.launch(headless=True)
            run.browser = f"chromium {browser.version}"
        except Exception as e:
            browser_error = redact(f"{type(e).__name__}: {str(e).splitlines()[0] if str(e) else ''}", 300)
            if pw:
                pw.stop()
                pw = None
    deadline = time.monotonic() + int(current_app.config.get("AUTOMATION_MAX_RUN_SECONDS", 600))
    try:
        for case in cases:
            res = TestResult(run_id=run.id, case_id=case.id, case_name=case.name, module=case.module, scenario=case.scenario,
                             status="skipped", attempts=0)
            db.session.add(res)
            db.session.flush()
            spec = SCENARIOS.get(case.scenario)
            if time.monotonic() > deadline:
                res.category, res.error_message = "configuration", "Run time limit reached; test not executed."
            elif spec is None:
                res.category, res.error_message = "configuration", f"Unknown scenario '{case.scenario}'."
            elif spec.kind == "browser" and browser is None:
                res.category = "configuration"
                res.error_message = f"Browser tests need Playwright and Chromium ({browser_error or 'not installed'})."
            else:
                _run_case(run, target, case, spec, browser, res)
            run.done += 1
            key = res.status if res.status in ("passed", "failed", "flaky") else "skipped"
            setattr(run, key, getattr(run, key) + 1)
            db.session.commit()
    finally:
        if browser:
            browser.close()
        if pw:
            pw.stop()
    run.status, run.finished_at = "completed", datetime.utcnow()
    db.session.commit()


def _run_case(run, target, case, spec, browser, res):
    try:
        params = jload(case.params, {})
        if not isinstance(params, dict):
            raise ConfigError("Test parameters must be a JSON object.")
    except ConfigError as e:
        res.status, res.category, res.error_message = "failed", e.category, str(e)
        return
    t0 = time.perf_counter()
    out = None
    for attempt in range(1, 2 + target.retries):
        out = _attempt(spec, params, target, browser)
        res.attempts = attempt
        if out["ok"]:
            break
    res.duration_ms = int((time.perf_counter() - t0) * 1000)
    res.steps = json.dumps(out["steps"])
    res.page_url = redact(out["url"], 500)
    res.console_errors = json.dumps(out["console"])
    res.network_failures = json.dumps(out["network"])
    if out["ok"]:
        res.status = "passed" if res.attempts == 1 else "flaky"
        if res.status == "flaky":
            res.category = "flaky"
        candidates.record_pass(run, res, case)
        return
    res.status, res.category = "failed", out["category"]
    res.error_message, res.stack_trace = out["message"], out["stack"]
    res.expected, res.actual = out["expected"], out["actual"]
    if out["screenshot"]:
        rel = f"{run.id}/{res.id}.png"
        path = os.path.join(evidence_dir(), rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as f:
            f.write(out["screenshot"])
        res.screenshot_path = rel
    candidates.process_failure(run, res, case, target)


def _attempt(spec, params, target, browser):
    steps, ctx = [], None
    out = {"ok": False, "category": "test_error", "message": "", "stack": None, "expected": None, "actual": None,
           "steps": steps, "url": target.base_url, "console": [], "network": [], "screenshot": None}
    try:
        ctx = HttpClient(target.base_url, target.timeout_ms / 1000) if spec.kind == "http" else \
            BrowserCtx(browser, target.base_url, target.timeout_ms)
        spec.fn(ctx, params, steps)
        if spec.kind == "browser":
            ctx.check_runtime(params)
        out["ok"] = True
    except ScenarioError as e:
        out.update(category=e.category, message=redact(str(e), 1000), expected=redact(e.expected, 500), actual=redact(e.actual, 500),
                   stack=redact(traceback.format_exc()))
    except Exception as e:  # unexpected errors usually mean a broken test, not a broken app
        out.update(category="test_error", message=redact(f"{type(e).__name__}: {e}", 1000), stack=redact(traceback.format_exc()))
    finally:
        if ctx is not None:
            ev = ctx.evidence()
            out.update(url=ev["url"], console=ev["console"], network=ev["network"])
            if not out["ok"] and spec.kind == "browser":
                out["screenshot"] = ctx.screenshot()
            ctx.close()
    return out
