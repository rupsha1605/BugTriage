import os

from flask import Flask, render_template
from flask_login import LoginManager
from flask_sqlalchemy import SQLAlchemy
from flask_wtf.csrf import CSRFProtect

db = SQLAlchemy()
login_manager = LoginManager()
csrf = CSRFProtect()


def create_app(config=None):
    app = Flask(__name__)
    app.config.from_object("config.Config")
    # Scanner settings can come from environment variables so your own config.py never needs editing.
    _truthy = lambda v: v.strip().lower() in ("1", "true", "yes")  # noqa: E731
    for key, cast in (("SCANNER_ALLOW_PRIVATE_TARGETS", _truthy), ("SCANNER_ALLOWED_HOSTS", lambda v: [h.strip() for h in v.split(",") if h.strip()]),
                      ("SCANNER_MAX_CONCURRENT", int), ("SCANNER_DELAY_S", float), ("SCANNER_MAX_SCAN_SECONDS", int)):
        if os.environ.get(key):
            app.config[key] = cast(os.environ[key])
    if config:
        app.config.update(config)

    db.init_app(app)
    csrf.init_app(app)
    login_manager.init_app(app)
    login_manager.login_view = "auth.login"

    from .routes import api, auth, automation, bugs, dashboard, scanner

    for bp in (auth.bp, bugs.bp, api.bp, dashboard.bp, automation.bp, scanner.bp):
        app.register_blueprint(bp)
    csrf.exempt(api.bp)  # API uses an API key instead of a session

    @app.context_processor
    def nav_counts():
        from flask_login import current_user

        if current_user.is_authenticated:
            from .automation.models import BugCandidate

            try:
                return {"pending_candidates": BugCandidate.query.filter_by(status="pending").count()}
            except Exception:
                db.session.rollback()
        return {"pending_candidates": 0}

    @app.errorhandler(403)
    def forbidden(_):
        return render_template("error.html", code=403, msg="You do not have permission to do that."), 403

    @app.errorhandler(404)
    def missing(_):
        return render_template("error.html", code=404, msg="That page does not exist."), 404

    @app.errorhandler(500)
    def server_error(_):
        db.session.rollback()
        return render_template("error.html", code=500, msg="Something went wrong. Please try again."), 500

    with app.app_context():
        from . import models  # noqa: F401
        from .automation import models as _automation_models  # noqa: F401
        from .scanner import models as _scanner_models  # noqa: F401
        from .migrations import ensure_schema

        db.create_all()      # creates only missing tables; existing tables and rows are untouched
        ensure_schema()      # additive column upgrades (bugs.source)
    return app
