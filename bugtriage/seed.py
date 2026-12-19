"""Development seed data.  Run once: python seed.py   (password for all: Password123!)"""
from datetime import datetime, timedelta

from app import create_app, db
from app.models import Bug, Project, User, log_change

app = create_app()
with app.app_context():
    if User.query.count():
        raise SystemExit("Database already has users; skipping seed.")
    users = {}
    for name, email, role in [("Admin", "admin@example.com", "admin"), ("Meera", "manager@example.com", "manager"),
                              ("Asha", "asha@example.com", "developer"), ("Ravi", "ravi@example.com", "developer"),
                              ("Tara", "tara@example.com", "tester")]:
        u = User(name=name, email=email, role=role)
        u.set_password("Password123!")
        db.session.add(u)
        users[name] = u
    web = Project.query.filter_by(name="Web Store").first()
    if web is None:
        web = Project(
            name="Web Store",
            description="Customer-facing shop"
        )
        db.session.add(web)

    api = Project.query.filter_by(name="Payments API").first()
    if api is None:
        api = Project(
            name="Payments API",
            description="Backend payment services"
        )
        db.session.add(api)

    db.session.flush()
    now = datetime.utcnow()
    rows = [
        (api, "Card payment crashes with 500 error", "Service returns a 500 error when paying by card; checkout is unavailable.", "outage", "production", 5, 5, 5, 4, 1800, 0.5, "Asha", "In Progress"),
        (web, "Session token leaks in redirect URL", "Security vulnerability: auth token appears in the redirect query string.", "security", "production", 4, 4, 4, 5, 400, 5, None, "Open"),
        (web, "Checkout fails on card payment", "Customers see an error after pressing Pay with a card.", "functional", "production", 4, 4, 4, 4, 900, 2, None, "Open"),
        (web, "CSV export drops last row", "Exported reports are missing the final data row.", "functional", "production", 3, 3, 2, 5, 60, 12, "Ravi", "Triaged"),
        (web, "Typo in settings header", "The word Settings is misspelled on the profile page.", "ui", "staging", 1, 1, 1, 5, 5, 20, None, "Open"),
        (api, "Slow response on invoice search", "Invoice search takes 8 seconds with 50k records.", "performance", "production", 3, 3, 3, 4, 150, 4, "Asha", "Open"),
    ]
    for p, t, d, cat, env, s, i, ur, r, n, age, who, st in rows:
        b = Bug(project=p, title=t, description=d, category=cat, environment=env, severity=s, impact=i, urgency=ur,
                reproducibility=r, affected_users=n, reporter=users["Tara"], status=st,
                assignee=users[who] if who else None, created_at=now - timedelta(days=age))
        b.recalculate()
        db.session.add(b)
        db.session.flush()
        log_change(b, users["Tara"], "created", None, t)
    done = Bug(project=web, title="Search box ignores filters", description="Filters are ignored after typing a search term.",
               category="functional", environment="production", severity=3, impact=3, urgency=3, reproducibility=4,
               affected_users=100, reporter=users["Tara"], assignee=users["Ravi"], status="Resolved",
               created_at=now - timedelta(days=9), resolved_at=now - timedelta(days=6))
    done.recalculate()
    db.session.add(done)
    db.session.commit()
    print("Seeded. Log in as admin@example.com / Password123!")
