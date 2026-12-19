"""Starter suite for demo_target/ (a small app with two deliberate bugs). Shows every pipeline stage."""
import json

from .. import db
from .models import TestCase, TestSuite

REDIR = [301, 302, 303, 307, 308]
DEMO_CASES = [
    ("Home page loads and greets the visitor", "Navigation", True,
     {"requests": [{"path": "/", "expect_text": "Welcome to Demo Shop"}]}),
    ("Items API returns a list", "API", True,
     {"requests": [{"path": "/api/items", "expect_json": {"items.0.name": "$exists"}}]}),
    ("Search finds a known product", "Search", True,
     {"requests": [{"path": "/search?q=lamp", "expect_text": "Desk lamp"}]}),
    ("Search API handles the query 'broken'", "Search", True,
     {"requests": [{"path": "/api/items?q=broken", "expect_status": 200}], "severity": 4, "impact": 3, "urgency": 3}),
    ("Bad password shows an error message", "Authentication", True,
     {"requests": [{"method": "POST", "path": "/login", "form": {"username": "demo", "password": "wrong"},
                    "expect_status": 200, "expect_text": "Invalid username or password"}], "severity": 4, "impact": 4, "urgency": 3}),
    ("Account page requires login", "Authorization", True,
     {"requests": [{"path": "/account", "expect_redirect_to": "/login"}]}),
    ("Item create, read and delete", "CRUD", True,
     {"requests": [
         {"method": "POST", "path": "/api/items", "json": {"name": "Test mug", "price": 7}, "expect_status": 201, "save": {"id": "id"}},
         {"path": "/api/items/{id}", "expect_json": {"name": "Test mug"}},
         {"method": "DELETE", "path": "/api/items/{id}", "expect_status": [200, 204]},
         {"path": "/api/items/{id}", "expect_status": 404}]}),
]
BROWSER_CASES = [  # disabled until Playwright + Chromium are installed
    ("Home page loads (browser)", "Navigation", "page_loads", {"path": "/", "expect_text": "Welcome to Demo Shop"}),
    ("Login then logout (browser)", "Authentication", "login_logout", {
        "login_path": "/login", "username": "demo", "password_env": "DEMO_PASSWORD", "username_selector": "#username",
        "password_selector": "#password", "submit_selector": "#submit", "success_selector": "#welcome",
        "logout_selector": "#logout", "after_logout_selector": "#username"}),
]


def create_demo_suite(target):
    suite = TestSuite(target=target, name="Demo Shop starter suite", description="Includes two deliberate bugs so you can see candidates created.")
    db.session.add(suite)
    pos = 0
    for name, module, enabled, params in DEMO_CASES:
        pos += 1
        db.session.add(TestCase(suite=suite, name=name, module=module, scenario="http_flow", params=json.dumps(params), enabled=enabled, position=pos))
    for name, module, scenario, params in BROWSER_CASES:
        pos += 1
        db.session.add(TestCase(suite=suite, name=name, module=module, scenario=scenario, params=json.dumps(params), enabled=False, position=pos,
                                description="Install Playwright + Chromium, set DEMO_PASSWORD=demo-pass, then enable."))
    db.session.commit()
    return suite
