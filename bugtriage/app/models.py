from datetime import datetime

from flask_login import UserMixin
from werkzeug.security import check_password_hash, generate_password_hash

from . import db, login_manager
from .services import prioritization as pr

ROLES = ("admin", "manager", "developer", "tester")
STATUSES = ("Open", "Triaged", "In Progress", "Resolved", "Closed", "Reopened")
UNRESOLVED = ("Open", "Triaged", "In Progress", "Reopened")
TRANSITIONS = {
    "Open": ("Triaged", "In Progress", "Closed"),
    "Triaged": ("Open", "In Progress", "Closed"),
    "In Progress": ("Triaged", "Resolved"),
    "Resolved": ("Closed", "Reopened"),
    "Closed": ("Reopened",),
    "Reopened": ("Triaged", "In Progress"),
}
CATEGORIES = ("functional", "ui", "performance", "security", "data_loss", "outage")
ENVIRONMENTS = ("production", "staging", "dev")


class User(UserMixin, db.Model):
    __tablename__ = "users"
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(100), nullable=False)
    email = db.Column(db.String(150), nullable=False, unique=True)
    password_hash = db.Column(db.String(255), nullable=False)
    role = db.Column(db.String(20), nullable=False, default="tester")
    created_at = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)
    __table_args__ = (db.CheckConstraint("role in ('admin','manager','developer','tester')", name="ck_users_role"),)

    def set_password(self, pw):
        self.password_hash = generate_password_hash(pw)

    def check_password(self, pw):
        return check_password_hash(self.password_hash, pw)


@login_manager.user_loader
def load_user(uid):
    return db.session.get(User, int(uid))


class Project(db.Model):
    __tablename__ = "projects"
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(120), nullable=False, unique=True)
    description = db.Column(db.Text)
    created_at = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)


class Bug(db.Model):
    __tablename__ = "bugs"
    id = db.Column(db.Integer, primary_key=True)
    project_id = db.Column(db.Integer, db.ForeignKey("projects.id"), nullable=False, index=True)
    title = db.Column(db.String(200), nullable=False)
    description = db.Column(db.Text, nullable=False)
    steps = db.Column(db.Text)
    expected = db.Column(db.Text)
    actual = db.Column(db.Text)
    category = db.Column(db.String(20), nullable=False, default="functional")
    environment = db.Column(db.String(20), nullable=False, default="production")
    severity = db.Column(db.SmallInteger, nullable=False)
    impact = db.Column(db.SmallInteger, nullable=False)
    urgency = db.Column(db.SmallInteger, nullable=False)
    reproducibility = db.Column(db.SmallInteger, nullable=False)
    affected_users = db.Column(db.Integer, nullable=False, default=0)
    priority_score = db.Column(db.Float, nullable=False, default=0)
    recommended_priority = db.Column(db.String(10), nullable=False, default="Low")
    override_priority = db.Column(db.String(10))
    status = db.Column(db.String(20), nullable=False, default="Open", index=True)
    reporter_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    assignee_id = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="SET NULL"), index=True)
    duplicate_of_id = db.Column(db.Integer, db.ForeignKey("bugs.id", ondelete="SET NULL"))
    created_at = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)
    updated_at = db.Column(db.DateTime, nullable=False, default=datetime.utcnow, onupdate=datetime.utcnow)
    resolved_at = db.Column(db.DateTime)
    source = db.Column(db.String(20), nullable=False, default="manual", server_default="manual", index=True)  # manual|automated
    __table_args__ = tuple(
        db.CheckConstraint(f"{c} between 1 and 5", name=f"ck_bugs_{c}")
        for c in ("severity", "impact", "urgency", "reproducibility")
    )

    project = db.relationship("Project")
    reporter = db.relationship("User", foreign_keys=[reporter_id])
    assignee = db.relationship("User", foreign_keys=[assignee_id])
    comments = db.relationship("BugComment", backref="bug", cascade="all, delete-orphan", order_by="BugComment.created_at")
    history = db.relationship("BugHistory", backref="bug", cascade="all, delete-orphan", order_by="BugHistory.created_at")

    @property
    def text(self):
        return f"{self.title}. {self.description}"

    @property
    def unresolved(self):
        return self.status in UNRESOLVED

    def assess(self, now=None):
        return pr.assess(
            severity=self.severity, impact=self.impact, urgency=self.urgency,
            reproducibility=self.reproducibility, created_at=self.created_at or datetime.utcnow(),
            unresolved=self.unresolved, category=self.category, environment=self.environment,
            affected_users=self.affected_users or 0, override=self.override_priority, now=now,
        )

    def recalculate(self):
        a = self.assess()
        self.priority_score, self.recommended_priority = a["score"], a["level"]
        return a

    @property
    def effective_priority(self):
        return self.override_priority or self.recommended_priority


class BugComment(db.Model):
    __tablename__ = "bug_comments"
    id = db.Column(db.Integer, primary_key=True)
    bug_id = db.Column(db.Integer, db.ForeignKey("bugs.id", ondelete="CASCADE"), nullable=False, index=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    body = db.Column(db.Text, nullable=False)
    created_at = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)
    user = db.relationship("User")


class BugHistory(db.Model):
    __tablename__ = "bug_history"
    id = db.Column(db.Integer, primary_key=True)
    bug_id = db.Column(db.Integer, db.ForeignKey("bugs.id", ondelete="CASCADE"), nullable=False, index=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"))
    field = db.Column(db.String(50), nullable=False)
    old_value = db.Column(db.Text)
    new_value = db.Column(db.Text)
    created_at = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)
    user = db.relationship("User")


class PriorityOverride(db.Model):
    __tablename__ = "priority_overrides"
    id = db.Column(db.Integer, primary_key=True)
    bug_id = db.Column(db.Integer, db.ForeignKey("bugs.id", ondelete="CASCADE"), nullable=False, index=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    recommended = db.Column(db.String(10), nullable=False)
    chosen = db.Column(db.String(10))
    reason = db.Column(db.Text, nullable=False)
    created_at = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)


class TestFailure(db.Model):
    """Automated failure. Stays 'pending' until a human verifies it into a Bug."""
    __tablename__ = "test_failures"
    id = db.Column(db.Integer, primary_key=True)
    test_name = db.Column(db.String(255), nullable=False)
    suite = db.Column(db.String(150), nullable=False)
    error_message = db.Column(db.Text, nullable=False)
    stack_trace = db.Column(db.Text)
    environment = db.Column(db.String(50), nullable=False)
    build_id = db.Column(db.String(80))
    occurred_at = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)
    status = db.Column(db.String(20), nullable=False, default="pending")  # pending|promoted|dismissed
    recommended_priority = db.Column(db.String(10))
    similar_bug_id = db.Column(db.Integer, db.ForeignKey("bugs.id", ondelete="SET NULL"))
    related_bug_id = db.Column(db.Integer, db.ForeignKey("bugs.id", ondelete="SET NULL"), index=True)


def log_change(bug, user, field, old, new):
    if str(old) != str(new):
        db.session.add(BugHistory(bug=bug, user_id=user.id if user else None, field=field,
                                  old_value=None if old is None else str(old),
                                  new_value=None if new is None else str(new)))
