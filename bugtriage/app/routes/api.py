import hmac
from datetime import datetime

from flask import Blueprint, current_app, jsonify, request

from .. import db
from ..models import TestFailure
from ..services import analytics, duplicates
from ..services.prioritization import assess, detect_category

bp = Blueprint("api", __name__, url_prefix="/api")


def authorized():
    key = request.headers.get("X-API-Key", "")
    return hmac.compare_digest(key, current_app.config["API_KEY"])


@bp.before_request
def check_key():
    if not authorized():
        return jsonify(error="Missing or invalid API key."), 401


@bp.route("/test-failures", methods=["POST"])
def ingest_failure():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify(error="Send a JSON object."), 400
    errors = {k: "Required." for k in ("test_name", "suite", "error_message", "environment")
              if not str(data.get(k, "")).strip()}
    when = datetime.utcnow()
    if data.get("timestamp"):
        try:
            when = datetime.fromisoformat(str(data["timestamp"]).replace("Z", "+00:00")).replace(tzinfo=None)
        except ValueError:
            errors["timestamp"] = "Use ISO 8601, e.g. 2026-10-12T09:30:00Z."
    if errors:
        return jsonify(errors=errors), 422

    from ..models import Bug

    text = f"{data['test_name']}. {data['error_message']}"
    cands = [(b.id, b.text) for b in Bug.query.filter(Bug.duplicate_of_id.is_(None)).all()]
    hits = duplicates.find_similar(text, cands, current_app.config["DUPLICATE_THRESHOLD"])
    cat = detect_category(data["error_message"])
    env = data["environment"].strip().lower()
    rec = assess(severity=3, impact=3, urgency=4 if env == "production" else 3, reproducibility=3,
                 created_at=datetime.utcnow(), category=cat,
                 environment="production" if env == "production" else "dev")["level"]
    f = TestFailure(test_name=data["test_name"][:255], suite=data["suite"][:150],
                    error_message=data["error_message"], stack_trace=data.get("stack_trace"),
                    environment=env[:50], build_id=str(data.get("build_id", ""))[:80] or None,
                    occurred_at=when, recommended_priority=rec,
                    similar_bug_id=hits[0]["id"] if hits else None)
    db.session.add(f)
    db.session.commit()
    return jsonify(id=f.id, status="pending_review", recommended_priority=rec, possible_duplicates=hits), 201


@bp.route("/queue")
def queue():
    return jsonify([{"id": b.id, "title": b.title, "priority": a["effective"], "score": a["score"],
                     "overdue": a["overdue"]} for b, a in analytics.ranked_queue()])
