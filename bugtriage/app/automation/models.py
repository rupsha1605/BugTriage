"""Mode B tables. Additive only: nothing here changes Mode A tables except Bug.source."""
import json
from datetime import datetime

from .. import db


def jload(value, default=None):
    default = [] if default is None else default
    try:
        return json.loads(value) if value else default
    except ValueError:
        return default


class TestTarget(db.Model):
    __test__ = False
    __tablename__ = "test_targets"
    id = db.Column(db.Integer, primary_key=True)
    project_id = db.Column(db.Integer, db.ForeignKey("projects.id"), nullable=False, index=True)
    name = db.Column(db.String(120), nullable=False)
    base_url = db.Column(db.String(500), nullable=False)
    environment = db.Column(db.String(20), nullable=False, default="local")
    authorized = db.Column(db.Boolean, nullable=False, default=False)
    timeout_ms = db.Column(db.Integer, nullable=False, default=15000)
    retries = db.Column(db.Integer, nullable=False, default=1)
    created_at = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)
    __table_args__ = (
        db.CheckConstraint("retries between 0 and 3", name="ck_targets_retries"),
        db.CheckConstraint("timeout_ms between 1000 and 120000", name="ck_targets_timeout"),
        db.CheckConstraint("environment in ('local','development','staging')", name="ck_targets_env"),
    )
    project = db.relationship("Project")
    suites = db.relationship("TestSuite", backref="target", cascade="all, delete-orphan")

    @property
    def bug_environment(self):
        return "staging" if self.environment == "staging" else "dev"


class TestSuite(db.Model):
    __test__ = False
    __tablename__ = "test_suites"
    id = db.Column(db.Integer, primary_key=True)
    target_id = db.Column(db.Integer, db.ForeignKey("test_targets.id", ondelete="CASCADE"), nullable=False, index=True)
    name = db.Column(db.String(150), nullable=False)
    description = db.Column(db.Text)
    enabled = db.Column(db.Boolean, nullable=False, default=True)
    created_at = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)
    cases = db.relationship("TestCase", backref="suite", cascade="all, delete-orphan", order_by="TestCase.position, TestCase.id")


class TestCase(db.Model):
    __test__ = False
    __tablename__ = "test_cases"
    id = db.Column(db.Integer, primary_key=True)
    suite_id = db.Column(db.Integer, db.ForeignKey("test_suites.id", ondelete="CASCADE"), nullable=False, index=True)
    name = db.Column(db.String(200), nullable=False)
    description = db.Column(db.Text)
    scenario = db.Column(db.String(50), nullable=False)
    params = db.Column(db.Text, nullable=False, default="{}")
    module = db.Column(db.String(100), nullable=False, default="General")
    enabled = db.Column(db.Boolean, nullable=False, default=True)
    position = db.Column(db.Integer, nullable=False, default=0)

    @property
    def param_dict(self):
        return jload(self.params, {})


class TestRun(db.Model):
    __test__ = False
    __tablename__ = "test_runs"
    id = db.Column(db.Integer, primary_key=True)
    suite_id = db.Column(db.Integer, db.ForeignKey("test_suites.id", ondelete="CASCADE"), nullable=False, index=True)
    case_id = db.Column(db.Integer, db.ForeignKey("test_cases.id", ondelete="SET NULL"))
    started_by = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="SET NULL"))
    retest_bug_id = db.Column(db.Integer, db.ForeignKey("bugs.id", ondelete="SET NULL"), index=True)
    status = db.Column(db.String(20), nullable=False, default="queued")  # queued|running|completed|error
    created_at = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)
    started_at = db.Column(db.DateTime)
    finished_at = db.Column(db.DateTime)
    total = db.Column(db.Integer, nullable=False, default=0)
    done = db.Column(db.Integer, nullable=False, default=0)
    passed = db.Column(db.Integer, nullable=False, default=0)
    failed = db.Column(db.Integer, nullable=False, default=0)
    skipped = db.Column(db.Integer, nullable=False, default=0)
    flaky = db.Column(db.Integer, nullable=False, default=0)
    browser = db.Column(db.String(80))
    platform = db.Column(db.String(150))
    environment = db.Column(db.String(20))
    base_url = db.Column(db.String(500))
    error_detail = db.Column(db.Text)
    suite = db.relationship("TestSuite", backref=db.backref("runs", cascade="all, delete-orphan"))
    case = db.relationship("TestCase")
    results = db.relationship("TestResult", backref="run", cascade="all, delete-orphan", order_by="TestResult.id")

    @property
    def duration_s(self):
        return round((self.finished_at - self.started_at).total_seconds(), 1) if self.started_at and self.finished_at else None


class TestResult(db.Model):
    __test__ = False
    __tablename__ = "test_results"
    id = db.Column(db.Integer, primary_key=True)
    run_id = db.Column(db.Integer, db.ForeignKey("test_runs.id", ondelete="CASCADE"), nullable=False, index=True)
    case_id = db.Column(db.Integer, db.ForeignKey("test_cases.id", ondelete="SET NULL"))
    case_name = db.Column(db.String(200), nullable=False)   # snapshots keep history readable if a case is edited/deleted
    module = db.Column(db.String(100))
    scenario = db.Column(db.String(50))
    status = db.Column(db.String(20), nullable=False)       # passed|failed|skipped|flaky
    category = db.Column(db.String(30))                     # functional|javascript_error|network_error|environment|configuration|test_error
    duration_ms = db.Column(db.Integer, nullable=False, default=0)
    attempts = db.Column(db.SmallInteger, nullable=False, default=1)
    error_message = db.Column(db.Text)
    stack_trace = db.Column(db.Text)
    page_url = db.Column(db.String(500))
    steps = db.Column(db.Text)
    expected = db.Column(db.Text)
    actual = db.Column(db.Text)
    console_errors = db.Column(db.Text)
    network_failures = db.Column(db.Text)
    screenshot_path = db.Column(db.String(300))
    fingerprint = db.Column(db.String(40), index=True)
    candidate_id = db.Column(db.Integer, db.ForeignKey("bug_candidates.id", ondelete="SET NULL"), index=True)
    bug_id = db.Column(db.Integer, db.ForeignKey("bugs.id", ondelete="SET NULL"), index=True)
    created_at = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)
    case = db.relationship("TestCase")
    bug = db.relationship("Bug")

    steps_list = property(lambda s: jload(s.steps))
    console_list = property(lambda s: jload(s.console_errors))
    network_list = property(lambda s: jload(s.network_failures))


class BugCandidate(db.Model):
    """Unconfirmed defect suspected from one or more failures. Becomes a Bug only when a human confirms it."""
    __tablename__ = "bug_candidates"
    id = db.Column(db.Integer, primary_key=True)
    project_id = db.Column(db.Integer, db.ForeignKey("projects.id"), nullable=False)
    case_id = db.Column(db.Integer, db.ForeignKey("test_cases.id", ondelete="SET NULL"))
    suite_name = db.Column(db.String(150))
    title = db.Column(db.String(200), nullable=False)
    description = db.Column(db.Text, nullable=False)
    steps = db.Column(db.Text)
    expected = db.Column(db.Text)
    actual = db.Column(db.Text)
    module = db.Column(db.String(100))
    environment = db.Column(db.String(20), nullable=False, default="dev")
    category = db.Column(db.String(20), nullable=False, default="functional")   # Bug.category value
    failure_category = db.Column(db.String(30))
    severity = db.Column(db.SmallInteger)
    impact = db.Column(db.SmallInteger)
    urgency = db.Column(db.SmallInteger)
    reproducibility = db.Column(db.SmallInteger)
    unknown_fields = db.Column(db.Text)       # JSON list of fields filled with neutral defaults
    priority_score = db.Column(db.Float)
    suggested_priority = db.Column(db.String(10))
    assessment = db.Column(db.Text)           # JSON: factors and escalations from the shared engine
    status = db.Column(db.String(12), nullable=False, default="pending", index=True)
    fingerprint = db.Column(db.String(40), nullable=False, index=True)
    occurrences = db.Column(db.Integer, nullable=False, default=1)
    first_seen = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)
    last_seen = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)
    duplicates = db.Column(db.Text)           # JSON: [{id,title,status,priority,score,why}]
    review_reason = db.Column(db.Text)
    reviewed_by = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="SET NULL"))
    reviewed_at = db.Column(db.DateTime)
    bug_id = db.Column(db.Integer, db.ForeignKey("bugs.id", ondelete="SET NULL"), index=True)
    __table_args__ = (db.CheckConstraint("status in ('pending','confirmed','rejected','linked')", name="ck_candidates_status"),)
    results = db.relationship("TestResult", backref="candidate", order_by="TestResult.id")
    bug = db.relationship("Bug")
    project = db.relationship("Project")
    reviewer = db.relationship("User")

    dup_list = property(lambda s: jload(s.duplicates))
    assessment_data = property(lambda s: jload(s.assessment, {}))
    unknown_list = property(lambda s: jload(s.unknown_fields))
