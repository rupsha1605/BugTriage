from datetime import datetime

from flask import Blueprint, abort, current_app, flash, jsonify, redirect, render_template, request, url_for
from flask_login import current_user, login_required

from .. import db
from ..models import (CATEGORIES, ENVIRONMENTS, TRANSITIONS, UNRESOLVED, Bug, BugComment, PriorityOverride,
                      Project, TestFailure, User, log_change)
from ..services import duplicates
from ..services.prioritization import LEVELS
from ..utils import roles_required, to_int

bp = Blueprint("bugs", __name__, url_prefix="/bugs")
SCORED = ("severity", "impact", "urgency", "reproducibility")
TRACKED = ("title", "description", "category", "environment", "affected_users", "project_id") + SCORED


def parse(form):
    e, d = {}, {}
    d["title"] = form.get("title", "").strip()
    d["description"] = form.get("description", "").strip()
    if not 5 <= len(d["title"]) <= 200:
        e["title"] = "Title must be 5 to 200 characters."
    if len(d["description"]) < 10:
        e["description"] = "Description must be at least 10 characters."
    for k in ("steps", "expected", "actual"):
        d[k] = form.get(k, "").strip()
    for k in SCORED:
        d[k] = to_int(form.get(k), 1, 5)
        if d[k] is None:
            e[k] = f"{k.title()} must be between 1 and 5."
    d["affected_users"] = to_int(form.get("affected_users", "0") or 0, 0, 10**9)
    if d["affected_users"] is None:
        e["affected_users"] = "Affected users must be a whole number, 0 or more."
    d["category"] = form.get("category")
    d["environment"] = form.get("environment")
    if d["category"] not in CATEGORIES:
        e["category"] = "Choose a category."
    if d["environment"] not in ENVIRONMENTS:
        e["environment"] = "Choose an environment."
    d["project_id"] = to_int(form.get("project_id"), 1, 10**9)
    if d["project_id"] is None or not db.session.get(Project, d["project_id"]):
        e["project_id"] = "Choose a project."
    return d, e


def duplicate_candidates(exclude_id=None):
    return [(b.id, b.text) for b in Bug.query.all() if b.id != exclude_id and b.duplicate_of_id is None]


@bp.route("/")
@login_required
def list_bugs():
    q = Bug.query
    term = request.args.get("q", "").strip()
    if term:
        like = f"%{term}%"
        q = q.filter(Bug.title.ilike(like) | Bug.description.ilike(like))
    for col in ("status", "project_id", "assignee_id", "severity", "source"):
        v = request.args.get(col)
        if v:
            q = q.filter(getattr(Bug, col) == v)
    bugs = q.order_by(Bug.priority_score.desc()).limit(200).all()
    return render_template("bug_list.html", bugs=bugs, projects=Project.query.all(),
                           developers=User.query.filter_by(role="developer").all(), args=request.args)


@bp.route("/new", methods=["GET", "POST"])
@login_required
def new():
    projects = Project.query.all()
    if request.method == "POST":
        d, e = parse(request.form)
        if not e:
            bug = Bug(reporter_id=current_user.id, **d)
            bug.recalculate()
            db.session.add(bug)
            db.session.flush()
            log_change(bug, current_user, "created", None, bug.title)
            db.session.commit()
            flash(f"Bug #{bug.id} reported.", "success")
            return redirect(url_for("bugs.detail", bug_id=bug.id))
        return render_template("bug_form.html", bug=None, errors=e, v=request.form, projects=projects), 400
    return render_template("bug_form.html", bug=None, errors={}, v={}, projects=projects)


@bp.route("/check-duplicates", methods=["POST"])
@login_required
def check_duplicates():
    data = request.get_json(silent=True) or {}
    text = f"{data.get('title', '')}. {data.get('description', '')}"
    hits = duplicates.find_similar(text, duplicate_candidates(data.get("exclude_id")),
                                   current_app.config["DUPLICATE_THRESHOLD"])
    titles = {b.id: b.title for b in Bug.query.filter(Bug.id.in_([h["id"] for h in hits])).all()}
    return jsonify([{**h, "title": titles.get(h["id"], "")} for h in hits])


@bp.route("/<int:bug_id>")
@login_required
def detail(bug_id):
    bug = db.get_or_404(Bug, bug_id)
    sims = duplicates.find_similar(bug.text, duplicate_candidates(bug.id), current_app.config["DUPLICATE_THRESHOLD"])
    similar = [(db.session.get(Bug, s["id"]), s["score"]) for s in sims]
    from ..automation.models import TestResult

    auto = TestResult.query.filter_by(bug_id=bug.id).order_by(TestResult.id.desc()).all()
    from ..scanner.models import Finding

    scan_findings = Finding.query.filter_by(bug_id=bug.id).all()
    return render_template("bug_detail.html", bug=bug, a=bug.assess(), similar=similar, auto=auto, scan_findings=scan_findings,
                           transitions=TRANSITIONS[bug.status], levels=LEVELS,
                           developers=User.query.filter_by(role="developer").all())


@bp.route("/<int:bug_id>/edit", methods=["GET", "POST"])
@login_required
def edit(bug_id):
    bug = db.get_or_404(Bug, bug_id)
    if current_user.role == "tester" and bug.reporter_id != current_user.id:
        abort(403)
    projects = Project.query.all()
    if request.method == "POST":
        d, e = parse(request.form)
        if e:
            return render_template("bug_form.html", bug=bug, errors=e, v=request.form, projects=projects), 400
        for k in ("steps", "expected", "actual"):
            setattr(bug, k, d.pop(k))
        for k, new in d.items():
            log_change(bug, current_user, k, getattr(bug, k), new)
            setattr(bug, k, new)
        bug.recalculate()
        db.session.commit()
        flash("Bug updated and priority recalculated.", "success")
        return redirect(url_for("bugs.detail", bug_id=bug.id))
    return render_template("bug_form.html", bug=bug, errors={}, v={}, projects=projects)


@bp.route("/<int:bug_id>/status", methods=["POST"])
@roles_required("admin", "manager", "developer")
def set_status(bug_id):
    bug = db.get_or_404(Bug, bug_id)
    new = request.form.get("status")
    if new not in TRANSITIONS[bug.status]:
        flash(f"Cannot move from {bug.status} to {new}.", "danger")
        return redirect(url_for("bugs.detail", bug_id=bug.id))
    log_change(bug, current_user, "status", bug.status, new)
    bug.status = new
    if new == "Resolved":
        bug.resolved_at = datetime.utcnow()
    elif new == "Reopened":
        bug.resolved_at = None
    bug.recalculate()
    db.session.commit()
    flash(f"Status changed to {new}.", "success")
    return redirect(url_for("bugs.detail", bug_id=bug.id))


@bp.route("/<int:bug_id>/assign", methods=["POST"])
@roles_required("admin", "manager")
def assign(bug_id):
    bug = db.get_or_404(Bug, bug_id)
    uid = request.form.get("assignee_id", type=int)
    dev = db.session.get(User, uid) if uid else None
    if uid and (not dev or dev.role != "developer"):
        flash("Choose a developer.", "danger")
        return redirect(url_for("bugs.detail", bug_id=bug.id))
    log_change(bug, current_user, "assignee", bug.assignee.name if bug.assignee else None, dev.name if dev else None)
    bug.assignee_id = dev.id if dev else None
    db.session.commit()
    flash("Assignment saved.", "success")
    return redirect(url_for("bugs.detail", bug_id=bug.id))


@bp.route("/<int:bug_id>/override", methods=["POST"])
@roles_required("admin", "manager")
def override(bug_id):
    bug = db.get_or_404(Bug, bug_id)
    chosen = request.form.get("priority") or None
    reason = request.form.get("reason", "").strip()
    if (chosen and chosen not in LEVELS) or len(reason) < 5:
        flash("Pick a valid priority and give a reason (5+ characters).", "danger")
        return redirect(url_for("bugs.detail", bug_id=bug.id))
    db.session.add(PriorityOverride(bug_id=bug.id, user_id=current_user.id,
                                    recommended=bug.recommended_priority, chosen=chosen, reason=reason))
    log_change(bug, current_user, "override_priority", bug.override_priority, chosen)
    bug.override_priority = chosen
    db.session.commit()
    flash("Override recorded." if chosen else "Override cleared.", "success")
    return redirect(url_for("bugs.detail", bug_id=bug.id))


@bp.route("/<int:bug_id>/comment", methods=["POST"])
@login_required
def comment(bug_id):
    bug = db.get_or_404(Bug, bug_id)
    body = request.form.get("body", "").strip()
    if body:
        db.session.add(BugComment(bug_id=bug.id, user_id=current_user.id, body=body))
        db.session.commit()
    return redirect(url_for("bugs.detail", bug_id=bug.id))


@bp.route("/<int:bug_id>/duplicate", methods=["POST"])
@login_required
def mark_duplicate(bug_id):
    bug = db.get_or_404(Bug, bug_id)
    target = db.session.get(Bug, request.form.get("duplicate_of_id", type=int) or 0)
    if not target or target.id == bug.id:
        flash("Enter the ID of the original bug.", "danger")
    else:
        log_change(bug, current_user, "duplicate_of", bug.duplicate_of_id, target.id)
        bug.duplicate_of_id = target.id
        if bug.status in UNRESOLVED:
            log_change(bug, current_user, "status", bug.status, "Closed")
            bug.status = "Closed"
        db.session.commit()
        flash(f"Marked as duplicate of #{target.id}.", "success")
    return redirect(url_for("bugs.detail", bug_id=bug.id))


@bp.route("/failures")
@roles_required("admin", "manager", "developer", "tester")
def failures():
    rows = TestFailure.query.order_by(TestFailure.occurred_at.desc()).limit(100).all()
    return render_template("failures.html", failures=rows, projects=Project.query.all())


@bp.route("/failures/<int:fid>/promote", methods=["POST"])
@roles_required("admin", "manager", "tester")
def promote_failure(fid):
    f = db.get_or_404(TestFailure, fid)
    pid = request.form.get("project_id", type=int)
    if f.status != "pending" or not db.session.get(Project, pid or 0):
        flash("Choose a project for a pending failure.", "danger")
        return redirect(url_for("bugs.failures"))
    from ..services.prioritization import detect_category

    bug = Bug(project_id=pid, title=f"[Test] {f.test_name}"[:200], description=f.error_message,
              steps=f"Run {f.suite} :: {f.test_name}", actual=(f.stack_trace or "")[:5000],
              category=detect_category(f.error_message), environment="dev" if f.environment != "production" else "production",
              severity=3, impact=3, urgency=3, reproducibility=4, reporter_id=current_user.id)
    bug.recalculate()
    db.session.add(bug)
    db.session.flush()
    log_change(bug, current_user, "created", None, f"verified from test failure #{f.id}")
    f.status, f.related_bug_id = "promoted", bug.id
    db.session.commit()
    flash(f"Verified and created bug #{bug.id}.", "success")
    return redirect(url_for("bugs.detail", bug_id=bug.id))


@bp.route("/failures/<int:fid>/dismiss", methods=["POST"])
@roles_required("admin", "manager", "tester")
def dismiss_failure(fid):
    f = db.get_or_404(TestFailure, fid)
    f.status = "dismissed"
    db.session.commit()
    return redirect(url_for("bugs.failures"))
