from datetime import datetime, timedelta

from app.services.prioritization import assess, level_for

NOW = datetime(2026, 1, 10, 12)
BASE = dict(severity=3, impact=3, urgency=3, reproducibility=3, created_at=NOW, now=NOW)


def test_formula_weights():
    a = assess(**{**BASE, "severity": 5, "impact": 5, "urgency": 5, "reproducibility": 5})
    assert a["score"] == round(0.30 * 5 + 0.25 * 5 + 0.20 * 5 + 0.15 * 5 + 0.10 * 1, 2)


def test_threshold_boundaries():
    assert level_for(4.0) == "Critical" and level_for(3.99) == "High"
    assert level_for(3.2) == "High" and level_for(3.19) == "Medium"
    assert level_for(2.4) == "Medium" and level_for(2.39) == "Low"


def test_security_in_production_is_always_critical():
    a = assess(**{**BASE, "severity": 1, "impact": 1, "urgency": 1, "reproducibility": 1, "category": "security"})
    assert a["level"] == "Critical" and any("always Critical" in e for e in a["escalations"])


def test_security_outside_production_is_at_least_high():
    a = assess(**{**BASE, "severity": 1, "impact": 1, "urgency": 1, "reproducibility": 1,
                  "category": "data_loss", "environment": "staging"})
    assert a["level"] == "High"


def test_sla_breach_raises_one_level():
    old = NOW - timedelta(days=15)
    a = assess(severity=2, impact=2, urgency=2, reproducibility=2, created_at=old, now=NOW)
    assert a["overdue"] and any("SLA breached" in e for e in a["escalations"])


def test_resolved_bug_is_never_overdue():
    a = assess(**{**BASE, "created_at": NOW - timedelta(days=90), "unresolved": False})
    assert not a["overdue"]


def test_override_is_recorded_not_applied_to_recommendation():
    a = assess(**{**BASE, "override": "Critical"})
    assert a["effective"] == "Critical" and a["level"] != "Critical"
