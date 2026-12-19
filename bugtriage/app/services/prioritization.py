"""Explainable, rule-based bug prioritization.

P = 0.30*S + 0.25*I + 0.20*U + 0.15*R + 0.10*A   (every input is 1..5)

Weights, thresholds and SLAs are starting assumptions: tune them against
real triage decisions (see evaluation/).  The score is a recommendation;
an authorized human can override it.
"""
from datetime import datetime, timedelta

WEIGHTS = {"severity": 0.30, "impact": 0.25, "urgency": 0.20, "reproducibility": 0.15, "age": 0.10}
THRESHOLDS = [(4.0, "Critical"), (3.2, "High"), (2.4, "Medium"), (0.0, "Low")]
SLA_HOURS = {"Critical": 24, "High": 72, "Medium": 168, "Low": 336}
LEVELS = ["Critical", "High", "Medium", "Low"]
RANK = {l: i for i, l in enumerate(LEVELS)}
HIGH_RISK = {"security", "data_loss", "outage"}
ACTIONS = {
    "Critical": "Assign now and start work immediately.",
    "High": "Assign today and schedule in the current sprint.",
    "Medium": "Plan for an upcoming sprint.",
    "Low": "Backlog; fix when convenient.",
}
KEYWORDS = {
    "security": ("vulnerab", "xss", "injection", "exploit", "breach", "token leak"),
    "data_loss": ("data loss", "corrupt", "lost data", "deleted"),
    "outage": ("outage", "service down", "500 error", "unavailable", "crash"),
}


def age_score(days):
    return 1 if days < 1 else 2 if days < 3 else 3 if days < 7 else 4 if days < 14 else 5


def level_for(score):
    return next(name for limit, name in THRESHOLDS if score >= limit)


def detect_category(text):
    t = (text or "").lower()
    for cat, words in KEYWORDS.items():
        if any(w in t for w in words):
            return cat
    return "functional"


def _raise_to(level, minimum):
    return minimum if RANK[level] > RANK[minimum] else level


def assess(*, severity, impact, urgency, reproducibility, created_at, unresolved=True,
           category="functional", environment="production", affected_users=0,
           override=None, now=None):
    now = now or datetime.utcnow()
    days = max((now - created_at).total_seconds() / 86400, 0)
    notes = []
    if affected_users >= 1000 and impact < 5:
        impact += 1
        notes.append("Reach of 1000+ users raised impact by 1.")

    inputs = {"severity": severity, "impact": impact, "urgency": urgency,
              "reproducibility": reproducibility, "age": age_score(days)}
    factors = [{"name": k, "value": v, "weight": WEIGHTS[k], "points": round(v * WEIGHTS[k], 3)}
               for k, v in inputs.items()]
    score = round(sum(f["points"] for f in factors), 2)
    level = level_for(score)
    escalations = list(notes)

    if category in HIGH_RISK and environment == "production":
        if level != "Critical":
            escalations.append(f"Rule: {category.replace('_', ' ')} in production is always Critical.")
        level = "Critical"
    elif category in HIGH_RISK:
        if level not in ("Critical", "High"):
            escalations.append(f"Rule: {category.replace('_', ' ')} is at least High.")
        level = _raise_to(level, "High")
    if severity == 5 and level not in ("Critical", "High"):
        escalations.append("Rule: severity 5 is at least High.")
        level = _raise_to(level, "High")

    due = created_at + timedelta(hours=SLA_HOURS[level])
    overdue = unresolved and now > due
    if overdue and level != "Critical":
        level = LEVELS[RANK[level] - 1]
        escalations.append("SLA breached: raised one level.")
        due = created_at + timedelta(hours=SLA_HOURS[level])

    effective = override or level
    if override and override != level:
        escalations.append(f"Manual override: {override} (recommendation was {level}).")
    return {"score": score, "level": level, "effective": effective, "factors": factors,
            "escalations": escalations, "action": ACTIONS[effective], "sla_due": due,
            "overdue": bool(overdue and now > due)}
