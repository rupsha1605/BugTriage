from flask import Blueprint, redirect, render_template, url_for
from flask_login import login_required

from ..models import UNRESOLVED, Bug, User
from ..automation import analytics as auto_analytics
from ..scanner import analytics as scan_analytics
from ..services import analytics

bp = Blueprint("dashboard", __name__)


@bp.route("/")
def home():
    return redirect(url_for("dashboard.index"))


@bp.route("/dashboard")
@login_required
def index():
    return render_template("dashboard.html", s=analytics.summary(), auto=auto_analytics.summary(), scan=scan_analytics.summary())


@bp.route("/queue")
@login_required
def queue():
    return render_template("queue.html", rows=analytics.ranked_queue())


@bp.route("/workload")
@login_required
def workload():
    rows = []
    for dev in User.query.filter_by(role="developer").order_by(User.name):
        bugs = Bug.query.filter(Bug.assignee_id == dev.id, Bug.status.in_(UNRESOLVED)).all()
        a = [b.assess() for b in bugs]
        rows.append({"dev": dev, "open": len(bugs),
                     "critical": sum(x["effective"] == "Critical" for x in a),
                     "overdue": sum(x["overdue"] for x in a)})
    unassigned = Bug.query.filter(Bug.assignee_id.is_(None), Bug.status.in_(UNRESOLVED)).all()
    return render_template("workload.html", rows=rows, unassigned=unassigned)
