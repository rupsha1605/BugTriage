import json
from datetime import datetime

from flask import Blueprint, abort, current_app, flash, jsonify, redirect, render_template, request, send_from_directory, url_for
from flask_login import current_user, login_required

from .. import db
from ..automation import candidates as cand_svc
from ..automation.models import BugCandidate, TestCase, TestResult, TestRun, TestSuite, TestTarget
from ..automation.runner import RunError, create_run, evidence_dir, start_run
from ..automation.safety import valid_base_url
from ..automation.scenarios import SCENARIOS
from ..automation.starter import create_demo_suite
from ..models import UNRESOLVED, Bug, Project, log_change
from ..utils import roles_required, to_int
from .bugs import parse

bp = Blueprint("automation", __name__, url_prefix="/automation")
MANAGE = ("admin", "manager")
RUN = ("admin", "manager", "tester", "developer")
REVIEW = ("admin", "manager", "tester")


@bp.route("/")
@login_required
def index():
    return render_template("automation/index.html", targets=TestTarget.query.order_by(TestTarget.name).all(),
                           runs=TestRun.query.order_by(TestRun.id.desc()).limit(8).all(),
                           pending=BugCandidate.query.filter_by(status="pending").count())


# ---------------------------------------------------------------- targets ----
def _parse_target(f):
    e, d = {}, {}
    d["name"] = f.get("name", "").strip()
    d["base_url"] = f.get("base_url", "").strip().rstrip("/")
    d["environment"] = f.get("environment")
    d["project_id"] = to_int(f.get("project_id"), 1, 10**9)
    d["timeout_ms"] = to_int(f.get("timeout_ms"), 1000, 120000)
    d["retries"] = to_int(f.get("retries"), 0, 3)
    d["authorized"] = f.get("authorized") == "on"
    if not 2 <= len(d["name"]) <= 120:
        e["name"] = "Name must be 2 to 120 characters."
    allowed = current_app.config.get("AUTOMATION_ALLOWED_HOSTS")
    if not valid_base_url(d["base_url"], allowed):
        e["base_url"] = "Enter a valid http(s) URL" + (f" on one of: {', '.join(allowed)}." if allowed else " without credentials.")
    if d["environment"] not in ("local", "development", "staging"):
        e["environment"] = "Choose local, development or staging."
    if d["project_id"] is None or not db.session.get(Project, d["project_id"]):
        e["project_id"] = "Choose a project."
    if d["timeout_ms"] is None:
        e["timeout_ms"] = "Timeout must be 1000 to 120000 ms."
    if d["retries"] is None:
        e["retries"] = "Retries must be 0 to 3."
    if not d["authorized"]:
        e["authorized"] = "Confirm that you own this application or are authorized to test it."
    return d, e


@bp.route("/targets/new", methods=["GET", "POST"])
@roles_required(*MANAGE)
def target_new():
    return _target_form(None)


@bp.route("/targets/<int:tid>/edit", methods=["GET", "POST"])
@roles_required(*MANAGE)
def target_edit(tid):
    return _target_form(db.get_or_404(TestTarget, tid))


def _target_form(t):
    projects = Project.query.all()
    if request.method == "POST":
        d, e = _parse_target(request.form)
        if e:
            return render_template("automation/target_form.html", t=t, errors=e, v=request.form, projects=projects), 400
        t = t or TestTarget()
        for k, v in d.items():
            setattr(t, k, v)
        db.session.add(t)
        db.session.commit()
        flash("Test target saved.", "success")
        return redirect(url_for("automation.index"))
    return render_template("automation/target_form.html", t=t, errors={}, v={}, projects=projects)


@bp.route("/targets/<int:tid>/suites", methods=["POST"])
@roles_required(*MANAGE)
def suite_new(tid):
    t = db.get_or_404(TestTarget, tid)
    name = request.form.get("name", "").strip()
    if len(name) < 2:
        flash("Suite name must be at least 2 characters.", "danger")
        return redirect(url_for("automation.index"))
    s = TestSuite(target=t, name=name, description=request.form.get("description", "").strip())
    db.session.add(s)
    db.session.commit()
    return redirect(url_for("automation.suite", sid=s.id))


@bp.route("/targets/<int:tid>/starter", methods=["POST"])
@roles_required(*MANAGE)
def starter(tid):
    s = create_demo_suite(db.get_or_404(TestTarget, tid))
    flash("Demo starter suite added. It is meant for demo_target/app.py.", "success")
    return redirect(url_for("automation.suite", sid=s.id))


# ----------------------------------------------------------------- suites ----
@bp.route("/suites/<int:sid>")
@login_required
def suite(sid):
    s = db.get_or_404(TestSuite, sid)
    runs = TestRun.query.filter_by(suite_id=s.id).order_by(TestRun.id.desc()).limit(10).all()
    return render_template("automation/suite.html", s=s, runs=runs)


@bp.route("/suites/<int:sid>/toggle", methods=["POST"])
@roles_required(*MANAGE)
def suite_toggle(sid):
    s = db.get_or_404(TestSuite, sid)
    s.enabled = not s.enabled
    db.session.commit()
    return redirect(url_for("automation.suite", sid=sid))


@bp.route("/suites/<int:sid>/cases/new", methods=["GET", "POST"])
@roles_required(*MANAGE)
def case_new(sid):
    return _case_form(db.get_or_404(TestSuite, sid), None)


@bp.route("/cases/<int:cid>/edit", methods=["GET", "POST"])
@roles_required(*MANAGE)
def case_edit(cid):
    c = db.get_or_404(TestCase, cid)
    return _case_form(c.suite, c)


def _case_form(s, c):
    if request.method == "POST":
        f, e = request.form, {}
        name, module, scen = f.get("name", "").strip(), f.get("module", "").strip() or "General", f.get("scenario")
        if not 2 <= len(name) <= 200:
            e["name"] = "Name must be 2 to 200 characters."
        if scen not in SCENARIOS:
            e["scenario"] = "Choose a scenario."
        try:
            params = json.loads(f.get("params") or "{}")
            if not isinstance(params, dict):
                raise ValueError
        except ValueError:
            e["params"] = "Parameters must be a valid JSON object."
        if not e:
            c = c or TestCase(suite=s, position=len(s.cases) + 1)
            c.name, c.module, c.scenario, c.description = name, module, scen, f.get("description", "").strip()
            c.params, c.enabled = json.dumps(params, indent=1), f.get("enabled") == "on"
            db.session.add(c)
            db.session.commit()
            flash("Test case saved.", "success")
            return redirect(url_for("automation.suite", sid=s.id))
        return render_template("automation/case_form.html", s=s, c=c, errors=e, v=f, scenarios=SCENARIOS), 400
    return render_template("automation/case_form.html", s=s, c=c, errors={}, v={}, scenarios=SCENARIOS)


@bp.route("/cases/<int:cid>/toggle", methods=["POST"])
@roles_required(*MANAGE)
def case_toggle(cid):
    c = db.get_or_404(TestCase, cid)
    c.enabled = not c.enabled
    db.session.commit()
    return redirect(url_for("automation.suite", sid=c.suite_id))


# ------------------------------------------------------------------- runs ----
def _launch(suite, case=None, bug_id=None):
    try:
        run = create_run(suite, current_user, case, bug_id)
    except RunError as e:
        flash(str(e), "danger")
        return redirect(url_for("automation.suite", sid=suite.id))
    start_run(run)
    return redirect(url_for("automation.run_detail", rid=run.id))


@bp.route("/suites/<int:sid>/run", methods=["POST"])
@roles_required(*RUN)
def run_suite(sid):
    return _launch(db.get_or_404(TestSuite, sid))


@bp.route("/cases/<int:cid>/run", methods=["POST"])
@roles_required(*RUN)
def run_case(cid):
    c = db.get_or_404(TestCase, cid)
    return _launch(c.suite, c)


@bp.route("/runs")
@login_required
def runs():
    return render_template("automation/runs.html", runs=TestRun.query.order_by(TestRun.id.desc()).limit(100).all())


@bp.route("/runs/<int:rid>")
@login_required
def run_detail(rid):
    return render_template("automation/run.html", run=db.get_or_404(TestRun, rid))


@bp.route("/runs/<int:rid>/status")
@login_required
def run_status(rid):
    r = db.get_or_404(TestRun, rid)
    return jsonify(status=r.status, done=r.done, total=r.total)


@bp.route("/results/<int:rid>")
@login_required
def result(rid):
    return render_template("automation/result.html", r=db.get_or_404(TestResult, rid))


@bp.route("/results/<int:rid>/screenshot")
@login_required
def screenshot(rid):
    r = db.get_or_404(TestResult, rid)
    if not r.screenshot_path:
        abort(404)
    return send_from_directory(evidence_dir(), r.screenshot_path)  # safe_join blocks path traversal


@bp.route("/results/<int:rid>/rerun", methods=["POST"])
@roles_required(*RUN)
def rerun(rid):
    r = db.get_or_404(TestResult, rid)
    if not r.case:
        flash("The test case no longer exists.", "danger")
        return redirect(url_for("automation.result", rid=rid))
    return _launch(r.case.suite, r.case, r.bug_id)


@bp.route("/bugs/<int:bug_id>/retest", methods=["POST"])
@roles_required(*RUN)
def retest_bug(bug_id):
    bug = db.get_or_404(Bug, bug_id)
    last = TestResult.query.filter(TestResult.bug_id == bug.id, TestResult.case_id.isnot(None)).order_by(TestResult.id.desc()).first()
    if not last:
        flash("This bug has no linked automated test to re-run.", "danger")
        return redirect(url_for("bugs.detail", bug_id=bug.id))
    return _launch(last.case.suite, None, bug.id)


# ------------------------------------------------------------- candidates ----
@bp.route("/candidates")
@login_required
def candidates():
    st = request.args.get("status", "pending")
    q = BugCandidate.query
    if st != "all":
        q = q.filter_by(status=st)
    return render_template("automation/candidates.html", rows=q.order_by(BugCandidate.last_seen.desc()).limit(200).all(), cur=st)


@bp.route("/candidates/<int:cid>")
@login_required
def candidate(cid):
    c = db.get_or_404(BugCandidate, cid)
    return render_template("automation/candidate.html", c=c, errors={}, v={}, projects=Project.query.all())


@bp.route("/candidates/<int:cid>/confirm", methods=["POST"])
@roles_required(*REVIEW)
def confirm(cid):
    c = db.get_or_404(BugCandidate, cid)
    if c.status != "pending":
        flash("This candidate has already been reviewed.", "warning")
        return redirect(url_for("automation.candidate", cid=cid))
    d, e = parse(request.form)
    if e:
        return render_template("automation/candidate.html", c=c, errors=e, v=request.form, projects=Project.query.all()), 400
    bug = Bug(reporter_id=current_user.id, source="automated", **d)
    bug.recalculate()
    db.session.add(bug)
    db.session.flush()
    log_change(bug, current_user, "created", None, f"confirmed from automated candidate #{c.id}")
    c.status, c.bug_id, c.reviewed_by, c.reviewed_at = "confirmed", bug.id, current_user.id, datetime.utcnow()
    for r in c.results:
        r.bug_id = bug.id
    db.session.commit()
    flash(f"Confirmed as bug #{bug.id}.", "success")
    return redirect(url_for("bugs.detail", bug_id=bug.id))


@bp.route("/candidates/<int:cid>/reject", methods=["POST"])
@roles_required(*REVIEW)
def reject(cid):
    c = db.get_or_404(BugCandidate, cid)
    reason = request.form.get("reason", "").strip()
    if c.status != "pending" or len(reason) < 5:
        flash("Give a reason of at least 5 characters for a pending candidate.", "danger")
        return redirect(url_for("automation.candidate", cid=cid))
    c.status, c.review_reason, c.reviewed_by, c.reviewed_at = "rejected", reason, current_user.id, datetime.utcnow()
    db.session.commit()
    flash("Marked as a false positive. Future identical failures are counted but will not create new candidates.", "success")
    return redirect(url_for("automation.candidates"))


@bp.route("/candidates/<int:cid>/link", methods=["POST"])
@roles_required(*REVIEW)
def link(cid):
    c = db.get_or_404(BugCandidate, cid)
    bug = db.session.get(Bug, request.form.get("bug_id", type=int) or 0)
    if c.status != "pending" or not bug:
        flash("Enter the ID of an existing bug for a pending candidate.", "danger")
        return redirect(url_for("automation.candidate", cid=cid))
    c.status, c.bug_id, c.reviewed_by, c.reviewed_at = "linked", bug.id, current_user.id, datetime.utcnow()
    for r in c.results:
        r.bug_id = bug.id
    log_change(bug, current_user, "automated_failure", None, f"linked from candidate #{c.id} ({c.occurrences} failure(s))")
    db.session.commit()
    flash(f"Linked to bug #{bug.id}. Results stay traceable individually.", "success")
    return redirect(url_for("bugs.detail", bug_id=bug.id))
