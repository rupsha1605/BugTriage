"""Configurable rules deciding which failures may become bug candidates."""
from flask import current_app

DEFAULT_RULES = {
    # failure categories allowed to create bug candidates
    "candidate_categories": ["functional", "javascript_error", "network_error"],
    # same-origin responses at or above this status count as network defects
    "server_error_min_status": 500,
    # requests / console lines matching these substrings are never treated as defects
    "ignore_url_patterns": ["favicon.ico", "google-analytics", "googletagmanager", "hotjar"],
    "ignore_console_patterns": ["favicon", "Download the React DevTools"],
}


def get_rules():
    try:
        return {**DEFAULT_RULES, **current_app.config.get("AUTOMATION_RULES", {})}
    except RuntimeError:
        return dict(DEFAULT_RULES)
