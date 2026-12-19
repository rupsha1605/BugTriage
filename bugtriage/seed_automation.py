"""Adds a demo test target + starter suite. Needs `python seed.py` first. Run:  python seed_automation.py"""
from app import create_app, db
from app.automation.models import TestTarget
from app.automation.starter import create_demo_suite
from app.models import Project

app = create_app()
with app.app_context():
    project = Project.query.first()
    if not project:
        raise SystemExit("No project found. Run python seed.py first.")
    if TestTarget.query.filter_by(name="Demo Shop (local)").first():
        raise SystemExit("Demo target already exists.")
    t = TestTarget(project_id=project.id, name="Demo Shop (local)", base_url="http://127.0.0.1:5001", environment="local",
                   authorized=True, timeout_ms=15000, retries=1)   # your own demo app, so authorized
    db.session.add(t)
    db.session.commit()
    create_demo_suite(t)
    print("Done. Start the demo app (python demo_target/app.py), then open Automation in the app.")
