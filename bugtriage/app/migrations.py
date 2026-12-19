"""Additive, idempotent schema upgrades. Never drops or rewrites existing data."""
from sqlalchemy import inspect, text

from . import db


def ensure_schema():
    """Called after db.create_all() (which creates any missing NEW tables)."""
    insp = inspect(db.engine)
    if "bugs" in insp.get_table_names():
        cols = {c["name"] for c in insp.get_columns("bugs")}
        if "source" not in cols:
            db.session.execute(text("ALTER TABLE bugs ADD COLUMN source VARCHAR(20) NOT NULL DEFAULT 'manual'"))
            db.session.commit()
            try:
                db.session.execute(text("CREATE INDEX ix_bugs_source ON bugs (source)"))
                db.session.commit()
            except Exception:
                db.session.rollback()
