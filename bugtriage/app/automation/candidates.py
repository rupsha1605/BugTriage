"""Turns qualifying failures into reviewable bug candidates, links repeats, and suggests priority
using the SAME prioritization service as Mode A (app/services/prioritization.py)."""
import hashlib
import json
import re
from datetime import datetime

from flask import current_app

from .. import db
from ..models import CATEGORIES, Bug, log_change
from ..services import duplicates
from ..services import prioritization as pr
from .models import BugCandidate
from .rules import get_rules
from .safety import redact

DEFAULT_SEVERITY = {"functional": 3, "javascript_error": 3, "network_error": 4}


def normalize(text):
    t = re.sub(r"https?://\S+", "<url>", (text or "").lower())
    t = re.sub(r"0x[0-9a-f]+|\b\d+\b", "<n>", t)
    return re.sub(r"\s+", " ", t).strip()[:300]


def fingerprint(case_id, category, message):
    return hashlib.sha1(f"{case_id}|{category}|{normalize(message)}".encode()).hexdigest()


def qualifies(result):
    return result.status == "failed" and result.category in get_rules()["candidate_categories"]


def _suggest(result, case, target, occurrences):
    p = case.param_dict if case else {}
    cat = p.get("bug_category", "functional")
    cat = cat if cat in CATEGORIES else "functional"
    unknown = [k for k in ("impact", "urgency", "affected_users") if k not in p]
    repro = p.get("reproducibility") or (5 if result.attempts > 1 or occurrences >= 3 else 3)
    vals = {"severity": p.get("severity", DEFAULT_SEVERITY.get(result.category, 3)),
            "impact": p.get("impact", 3), "urgency": p.get("urgency", 3), "reproducibility": repro}
    if result.attempts == 1 and occurrences < 3 and "reproducibility" not in p:
        unknown.append("reproducibility")
    a = pr.assess(created_at=datetime.utcnow(), category=cat, environment=target.bug_environment,
                  affected_users=int(p.get("affected_users", 0)), **vals)
    return cat, vals, unknown, a


def find_duplicates(text, title):
    threshold = float(current_app.config.get("AUTOMATION_DUPLICATE_THRESHOLD", current_app.config.get("DUPLICATE_THRESHOLD", 0.30)))
    bugs = {b.id: b for b in Bug.query.filter(Bug.duplicate_of_id.is_(None)).all()}
    out, nt = {}, normalize(title)
    for b in bugs.values():
        if normalize(b.title) == nt:
            out[b.id] = (1.0, "Identical title")
    for h in duplicates.find_similar(text, [(b.id, b.text) for b in bugs.values()], threshold):
        out.setdefault(h["id"], (h["score"], "Similar wording (TF-IDF cosine)"))
    ranked = sorted(out.items(), key=lambda kv: -kv[1][0])[:3]
    return [{"id": i, "title": bugs[i].title, "status": bugs[i].status, "priority": bugs[i].effective_priority,
             "score": round(s, 2), "why": why} for i, (s, why) in ranked]


def _new_candidate(run, result, case, target, fp):
    title = f"[Auto] {result.case_name}: {(result.error_message or 'failure').splitlines()[0]}"[:200]
    cat, vals, unknown, a = _suggest(result, case, target, 1)
    steps = "\n".join(result.steps_list) or f"Run test '{result.case_name}' ({result.scenario}) against {target.base_url}"
    desc = (f"Automated test '{result.case_name}' in suite '{run.suite.name}' failed against {target.name} "
            f"({target.environment}). Failure type: {result.category}. Error: {result.error_message}")
    text = f"{title}. {desc} {result.case_name}"
    c = BugCandidate(project_id=target.project_id, case_id=case.id if case else None, suite_name=run.suite.name, title=title,
                     description=desc, steps=steps, expected=result.expected, actual=result.actual, module=result.module,
                     environment=target.bug_environment, category=cat, failure_category=result.category, unknown_fields=json.dumps(unknown),
                     priority_score=a["score"], suggested_priority=a["level"], fingerprint=fp,
                     assessment=json.dumps({"factors": a["factors"], "escalations": a["escalations"], "action": a["action"]}),
                     duplicates=json.dumps(find_duplicates(text, title)), **vals)
    db.session.add(c)
    db.session.flush()
    return c


def process_failure(run, result, case, target):
    """Link or create. A failed test is never a confirmed bug; it is at most a candidate."""
    db.session.flush()
    fp = fingerprint(case.id if case else result.case_name, result.category, result.error_message)
    result.fingerprint = fp
    if run.retest_bug_id and case and _linked_before(run.retest_bug_id, case.id):
        result.bug_id = run.retest_bug_id
        bug = db.session.get(Bug, run.retest_bug_id)
        log_change(bug, None, "retest", None, f"FAILED again in run #{run.id} (result #{result.id}); bug is {bug.status}")
        return
    if not qualifies(result):
        return
    cand = BugCandidate.query.filter_by(fingerprint=fp).first()
    if cand is None:
        cand = _new_candidate(run, result, case, target, fp)
    else:
        cand.occurrences += 1
        cand.last_seen = datetime.utcnow()
        if cand.status == "pending":  # more evidence can raise reproducibility, never lower it
            cand.reproducibility = max(cand.reproducibility or 0, 5 if cand.occurrences >= 3 else 3)
    result.candidate_id = cand.id
    if cand.bug_id:
        result.bug_id = cand.bug_id
        bug = db.session.get(Bug, cand.bug_id)
        log_change(bug, None, "automated_failure", None, f"run #{run.id} result #{result.id} ({bug.status} at the time)")


def record_pass(run, result, case):
    if run.retest_bug_id and case and _linked_before(run.retest_bug_id, case.id):
        db.session.flush()
        result.bug_id = run.retest_bug_id
        bug = db.session.get(Bug, run.retest_bug_id)
        log_change(bug, None, "retest", None, f"PASSED in run #{run.id} (result #{result.id}); bug is {bug.status}")


def _linked_before(bug_id, case_id):
    from .models import TestResult
    return TestResult.query.filter(TestResult.bug_id == bug_id, TestResult.case_id == case_id).first() is not None
