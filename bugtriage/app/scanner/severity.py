"""Documented, rule-based severity and confidence. No machine learning is involved.

Severity (impact of the issue) and confidence (how sure we are it is real) are computed and stored separately.
Mode A's prioritization engine later decides urgency; this module never produces a priority.
"""
SEVERITIES = ["Critical", "High", "Medium", "Low", "Informational"]
RANK = {s: i for i, s in enumerate(SEVERITIES)}
BUG_SEVERITY = {"Critical": 5, "High": 4, "Medium": 3, "Low": 2, "Informational": 1}   # Mode A's 1-5 scale

# check_id -> base severity. Edit this table to tune the scanner; every decision is explained in the report.
BASE = {
    "site_wide_failure": "Critical", "exposed_secret": "Critical",
    "page_5xx": "High", "redirect_loop": "High",
    "page_4xx": "Medium", "page_timeout": "Medium", "resource_script_css": "Medium", "js_error": "Medium",
    "mixed_content_active": "Medium", "insecure_form_action": "Medium", "button_error": "Medium",
    "form_empty_required_submitted": "Medium", "failed_request": "Medium", "http_only_site": "Medium",
    "resource_image": "Low", "resource_other": "Low", "resource_wrong_type": "Low", "mixed_content_passive": "Low",
    "console_error": "Low", "form_constraint_inconsistent": "Low", "form_invalid_pattern": "Low", "form_no_submit": "Low",
    "form_email_field_type": "Low", "redirect_chain": "Low", "header_csp": "Low", "header_xfo": "Low", "header_hsts": "Low",
    "cookie_flags": "Low", "placeholder_link": "Low",
    "header_nosniff": "Informational", "header_referrer": "Informational", "secret_review": "Informational",
    "third_party_issue": "Informational",
    "a11y_serious": "Medium", "a11y_minor": "Low",
}
CAN_ESCALATE_BY_SPREAD = {"page_4xx", "page_timeout", "resource_script_css", "js_error", "failed_request", "resource_image",
                          "resource_other", "console_error", "button_error"}
NEVER_ESCALATE = {"exposed_secret", "secret_review", "third_party_issue"}
# Page importance only raises functional defects. Site-wide configuration, accessibility and informational findings
# are not made more severe just because the home page happens to be affected.
IMPORTANCE_ESCALATES = {"page_4xx", "page_timeout", "resource_script_css", "resource_image", "js_error", "failed_request", "button_error",
                        "form_empty_required_submitted", "form_constraint_inconsistent", "form_invalid_pattern"}


def _shift(sev, steps):
    return SEVERITIES[max(0, min(len(SEVERITIES) - 1, RANK[sev] + steps))]


def assess(check_id, strength, deterministic=False, reproduced=False, affected_pages=1, scanned_pages=1, importance=0,
           third_party=False, system_wide=False):
    """strength: 'direct' (observed outright), 'tool' (reported by an analysis library), 'heuristic' (inferred)."""
    reasons = []
    key = "third_party_issue" if third_party else check_id
    sev = BASE.get(key, "Low")
    reasons.append(f"Base severity for '{check_id}' is {sev}." if not third_party else
                   "Issue comes from a third-party resource, so it is informational rather than an application defect.")

    spread = affected_pages >= max(3, 0.3 * max(scanned_pages, 1))
    if spread and key in CAN_ESCALATE_BY_SPREAD and RANK[sev] > RANK["High"]:
        sev = _shift(sev, -1)
        reasons.append(f"Raised one level because it affects {affected_pages} of {scanned_pages} scanned pages.")
    if importance >= 3 and key in IMPORTANCE_ESCALATES and RANK[sev] > RANK["High"]:
        sev = _shift(sev, -1)
        reasons.append("Raised one level because it occurs on an important page (home, login, sign-up, checkout or account).")
    if check_id == "page_5xx" and importance == 0 and affected_pages == 1 and not system_wide and not third_party:
        sev = _shift(sev, +1)
        reasons.append("Lowered one level: only a single, low-importance page returned a server error.")

    if sev == "Critical":
        if system_wide and check_id == "site_wide_failure" and reproduced:
            reasons.append("Critical because a majority of scanned pages failed and the failure was reproduced.")
        elif check_id == "exposed_secret" and strength == "direct":
            reasons.append("Critical because a credential in a recognised, provider-specific format is publicly served (value masked in this report).")
        else:
            sev = "High"
            reasons.append("Capped at High: Critical requires strong, reproduced evidence.")

    if strength == "direct" and (deterministic or reproduced):
        conf = "High"
        reasons.append("High confidence: observed directly" + (" and reproduced." if reproduced else " and deterministic."))
    elif strength in ("tool", "direct") or (strength == "heuristic" and reproduced):
        conf = "Medium"
        reasons.append("Medium confidence: " + ("reported by an analysis tool." if strength == "tool" else "observed once, or inferred and reproduced."))
    else:
        conf = "Low"
        reasons.append("Low confidence: inferred from page behaviour; needs human review.")
    return {"severity": sev, "confidence": conf, "reasons": reasons}
