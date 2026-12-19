import json
from datetime import datetime

from .. import db


def jl(value, default=None):
    default = [] if default is None else default
    try:
        return json.loads(value) if value else default
    except ValueError:
        return default


class WebsiteScan(db.Model):
    __tablename__ = "website_scans"
    id = db.Column(db.Integer, primary_key=True)
    project_id = db.Column(db.Integer, db.ForeignKey("projects.id"), nullable=False, index=True)
    created_by = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="SET NULL"))
    target_url = db.Column(db.String(500), nullable=False)
    origin = db.Column(db.String(300), nullable=False, index=True)
    environment = db.Column(db.String(12), nullable=False, default="production")
    profile = db.Column(db.String(14), nullable=False, default="quick")
    max_pages = db.Column(db.Integer, nullable=False, default=10)
    max_depth = db.Column(db.Integer, nullable=False, default=2)
    page_timeout_ms = db.Column(db.Integer, nullable=False, default=15000)
    status = db.Column(db.String(12), nullable=False, default="queued", index=True)
    cancel_requested = db.Column(db.Boolean, nullable=False, default=False)
    authorized_at = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)   # the user's permission attestation
    auth_config = db.Column(db.Text)            # JSON; never contains a password, only the NAME of an environment variable
    authenticated = db.Column(db.Boolean, nullable=False, default=False)
    created_at = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)
    started_at = db.Column(db.DateTime)
    finished_at = db.Column(db.DateTime)
    pages_discovered = db.Column(db.Integer, nullable=False, default=0)
    pages_scanned = db.Column(db.Integer, nullable=False, default=0)
    pages_failed = db.Column(db.Integer, nullable=False, default=0)
    pages_skipped = db.Column(db.Integer, nullable=False, default=0)
    checks_passed = db.Column(db.Integer, nullable=False, default=0)
    checks_failed = db.Column(db.Integer, nullable=False, default=0)
    checks_skipped = db.Column(db.Integer, nullable=False, default=0)
    findings_count = db.Column(db.Integer, nullable=False, default=0)
    limitations = db.Column(db.Text)
    check_summary = db.Column(db.Text)
    error_detail = db.Column(db.Text)
    __table_args__ = (
        db.CheckConstraint("profile in ('quick','comprehensive')", name="ck_scans_profile"),
        db.CheckConstraint("status in ('queued','running','completed','failed','cancelled')", name="ck_scans_status"),
        db.CheckConstraint("max_pages between 1 and 100", name="ck_scans_pages"),
        db.CheckConstraint("max_depth between 0 and 5", name="ck_scans_depth"),
    )
    project = db.relationship("Project")
    creator = db.relationship("User")
    pages = db.relationship("ScannedPage", backref="scan", cascade="all, delete-orphan", order_by="ScannedPage.id")
    limitation_list = property(lambda s: jl(s.limitations))
    summary = property(lambda s: jl(s.check_summary, {}))

    @property
    def checks_total(self):
        return self.checks_passed + self.checks_failed + self.checks_skipped

    @property
    def active(self):
        return self.status in ("queued", "running")

    @property
    def duration_s(self):
        return round((self.finished_at - self.started_at).total_seconds(), 1) if self.started_at and self.finished_at else None


class ScannedPage(db.Model):
    __tablename__ = "scanned_pages"
    id = db.Column(db.Integer, primary_key=True)
    scan_id = db.Column(db.Integer, db.ForeignKey("website_scans.id", ondelete="CASCADE"), nullable=False, index=True)
    url = db.Column(db.String(1000), nullable=False)
    parent_url = db.Column(db.String(1000))
    depth = db.Column(db.Integer, nullable=False, default=0)
    status = db.Column(db.String(10), nullable=False, default="queued")   # queued|scanned|failed|skipped|blocked
    http_status = db.Column(db.Integer)
    title = db.Column(db.String(300))
    load_ms = db.Column(db.Integer)
    importance = db.Column(db.SmallInteger, nullable=False, default=0)
    in_nav = db.Column(db.Boolean, nullable=False, default=False)
    note = db.Column(db.Text)
    screenshot_path = db.Column(db.String(300))


class Finding(db.Model):
    """One distinct problem on one website. Seen again on other pages or in later scans = more occurrences, same row."""
    __tablename__ = "scan_findings"
    id = db.Column(db.Integer, primary_key=True)
    project_id = db.Column(db.Integer, db.ForeignKey("projects.id"), nullable=False, index=True)
    origin = db.Column(db.String(300), nullable=False, index=True)
    fingerprint = db.Column(db.String(40), nullable=False)
    check_id = db.Column(db.String(60), nullable=False)
    category = db.Column(db.String(30), nullable=False, index=True)
    title = db.Column(db.String(250), nullable=False)
    description = db.Column(db.Text)
    expected = db.Column(db.Text)
    observed = db.Column(db.Text)
    steps = db.Column(db.Text)
    remediation = db.Column(db.Text)
    meta = db.Column(db.Text)                  # JSON: strength, deterministic, security, third_party
    severity = db.Column(db.String(14), nullable=False, default="Low", index=True)
    confidence = db.Column(db.String(8), nullable=False, default="Low")
    severity_reasons = db.Column(db.Text)      # JSON list
    severity_override = db.Column(db.String(14))
    override_reason = db.Column(db.Text)
    needs_review = db.Column(db.Boolean, nullable=False, default=False)
    review_status = db.Column(db.String(10), nullable=False, default="pending", index=True)   # pending|confirmed|rejected|linked
    review_reason = db.Column(db.Text)
    reviewed_by = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="SET NULL"))
    reviewed_at = db.Column(db.DateTime)
    bug_id = db.Column(db.Integer, db.ForeignKey("bugs.id", ondelete="SET NULL"), index=True)
    first_seen_scan_id = db.Column(db.Integer, db.ForeignKey("website_scans.id", ondelete="SET NULL"))
    last_seen_scan_id = db.Column(db.Integer, db.ForeignKey("website_scans.id", ondelete="SET NULL"))
    scans_seen = db.Column(db.Integer, nullable=False, default=1)
    occurrence_count = db.Column(db.Integer, nullable=False, default=0)
    last_seen_at = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)
    created_at = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)
    __table_args__ = (
        db.UniqueConstraint("project_id", "origin", "fingerprint", name="uq_findings_site_fp"),
        db.CheckConstraint("review_status in ('pending','confirmed','rejected','linked')", name="ck_findings_review"),
    )
    project = db.relationship("Project")
    bug = db.relationship("Bug")
    occurrences = db.relationship("FindingOccurrence", backref="finding", cascade="all, delete-orphan", order_by="FindingOccurrence.id")
    audit = db.relationship("FindingAudit", backref="finding", cascade="all, delete-orphan", order_by="FindingAudit.id")
    meta_data = property(lambda s: jl(s.meta, {}))
    reasons = property(lambda s: jl(s.severity_reasons))
    steps_list = property(lambda s: jl(s.steps))

    @property
    def effective_severity(self):
        return self.severity_override or self.severity


class FindingOccurrence(db.Model):
    __tablename__ = "finding_occurrences"
    id = db.Column(db.Integer, primary_key=True)
    finding_id = db.Column(db.Integer, db.ForeignKey("scan_findings.id", ondelete="CASCADE"), nullable=False, index=True)
    scan_id = db.Column(db.Integer, db.ForeignKey("website_scans.id", ondelete="CASCADE"), nullable=False, index=True)
    page_id = db.Column(db.Integer, db.ForeignKey("scanned_pages.id", ondelete="SET NULL"))
    url = db.Column(db.String(1000), nullable=False)
    evidence = db.Column(db.Text)
    created_at = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)
    page = db.relationship("ScannedPage")
    scan = db.relationship("WebsiteScan")
    evidence_data = property(lambda s: jl(s.evidence, {}))


class FindingAudit(db.Model):
    __tablename__ = "finding_audit"
    id = db.Column(db.Integer, primary_key=True)
    finding_id = db.Column(db.Integer, db.ForeignKey("scan_findings.id", ondelete="CASCADE"), nullable=False, index=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="SET NULL"))
    action = db.Column(db.String(30), nullable=False)
    old_value = db.Column(db.String(200))
    new_value = db.Column(db.String(200))
    note = db.Column(db.Text)
    created_at = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)
    user = db.relationship("User")
