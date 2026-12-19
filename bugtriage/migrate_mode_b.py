"""Safe, additive upgrade for an existing Mode A database. Run once (re-running is harmless):  python migrate_mode_b.py

What it does: backs up SQLite files, creates the NEW Mode B tables, adds one column (bugs.source, default 'manual').
What it never does: drop, rename, or rewrite any existing table or row.
"""
import os
import shutil
from datetime import datetime

from sqlalchemy import create_engine, inspect, text

from config import Config

uri = os.environ.get("DATABASE_URL", Config.SQLALCHEMY_DATABASE_URI)


def counts():
    eng = create_engine(uri)
    insp = inspect(eng)
    with eng.connect() as c:
        return {t: c.execute(text(f"SELECT COUNT(*) FROM {t}")).scalar() for t in ("users", "projects", "bugs", "bug_history", "bug_comments") if insp.has_table(t)}


before = counts()
if uri.startswith("sqlite:///"):
    path = uri.replace("sqlite:///", "", 1)
    for cand in (path, os.path.join("instance", path)):
        if os.path.exists(cand):
            backup = f"{cand}.backup-{datetime.now():%Y%m%d-%H%M%S}"
            shutil.copy2(cand, backup)
            print("Backed up SQLite database to", backup)
            break
else:
    print("MySQL detected. Back up first if you care about the data:  mysqldump -u root bugtriage > backup.sql")

from app import create_app  # noqa: E402  (create_app runs create_all + ensure_schema)

create_app()
after = counts()
print("Row counts before:", before)
print("Row counts after: ", after)
assert all(after.get(k) == v for k, v in before.items()), "Row counts changed. Restore your backup."
print("Mode B upgrade complete. Existing records are unchanged.")
