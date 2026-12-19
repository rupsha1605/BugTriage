import pytest

from app import create_app, db
from app.models import Project, User


@pytest.fixture()
def app():
    app = create_app({"TESTING": True, "SQLALCHEMY_DATABASE_URI": "sqlite://", "WTF_CSRF_ENABLED": False, "API_KEY": "k"})
    with app.app_context():
        for name, role in [("Ann", "admin"), ("Tess", "tester"), ("Dev", "developer")]:
            u = User(name=name, email=f"{name.lower()}@x.com", role=role)
            u.set_password("password1")
            db.session.add(u)
        db.session.add(Project(name="Demo"))
        db.session.commit()
    return app


@pytest.fixture()
def client(app):
    return app.test_client()


def login(client, who):
    return client.post("/login", data={"email": f"{who}@x.com", "password": "password1"}, follow_redirects=True)


BUG = {"title": "Checkout button does nothing", "description": "Clicking pay does nothing on Safari.", "project_id": 1,
       "category": "functional", "environment": "production", "severity": 4, "impact": 4, "urgency": 3,
       "reproducibility": 5, "affected_users": 50}
