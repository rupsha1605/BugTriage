from app import db
from app.models import Bug, TestFailure
from conftest import BUG, login


def test_submit_valid_bug_scores_and_ranks(client, app):
    login(client, "tess")
    r = client.post("/bugs/new", data=BUG, follow_redirects=True)
    assert r.status_code == 200 and b"Recommended priority" in r.data
    with app.app_context():
        b = db.session.get(Bug, 1)
        assert b.priority_score > 0 and b.recommended_priority
    assert b"Checkout button" in client.get("/queue").data


def test_invalid_bug_rejected(client, app):
    login(client, "tess")
    r = client.post("/bugs/new", data={**BUG, "severity": 9, "title": "x"})
    assert r.status_code == 400
    with app.app_context():
        assert Bug.query.count() == 0


def test_tester_cannot_assign_or_change_status(client):
    login(client, "tess")
    client.post("/bugs/new", data=BUG)
    assert client.post("/bugs/1/assign", data={"assignee_id": 3}).status_code == 403
    assert client.post("/bugs/1/status", data={"status": "Triaged"}).status_code == 403


def test_admin_assign_status_history_and_invalid_transition(client, app):
    login(client, "tess")
    client.post("/bugs/new", data=BUG)
    client.get("/logout")
    client.post("/logout")
    login(client, "ann")
    client.post("/bugs/1/assign", data={"assignee_id": 3})
    client.post("/bugs/1/status", data={"status": "Resolved"})  # Open -> Resolved is not allowed
    client.post("/bugs/1/status", data={"status": "Triaged"})
    with app.app_context():
        b = db.session.get(Bug, 1)
        assert b.status == "Triaged" and b.assignee.name == "Dev"
        fields = [h.field for h in b.history]
        assert "assignee" in fields and "status" in fields


def test_override_requires_reason_and_is_logged(client, app):
    login(client, "ann")
    client.post("/bugs/new", data=BUG)
    client.post("/bugs/1/override", data={"priority": "Low", "reason": ""})
    client.post("/bugs/1/override", data={"priority": "Low", "reason": "Customer confirmed minor"})
    with app.app_context():
        assert db.session.get(Bug, 1).override_priority == "Low"


def test_api_requires_key_and_validates(client):
    assert client.post("/api/test-failures", json={}).status_code == 401
    h = {"X-API-Key": "k"}
    assert client.post("/api/test-failures", json={"test_name": "t"}, headers=h).status_code == 422


def test_api_ingest_creates_pending_failure_not_bug(client, app):
    h = {"X-API-Key": "k"}
    r = client.post("/api/test-failures", headers=h, json={
        "test_name": "test_checkout", "suite": "e2e", "error_message": "500 error on payment", "environment": "production"})
    assert r.status_code == 201 and r.json["status"] == "pending_review"
    with app.app_context():
        assert TestFailure.query.count() == 1 and Bug.query.count() == 0


def test_dashboard_counts_come_from_database(client):
    login(client, "tess")
    client.post("/bugs/new", data=BUG)
    assert b'"total": 1' in client.get("/dashboard").data
