"""
SQLAlchemy ORM models.

Tables:
    users            - application accounts
    scans            - one row per scan job/run
    scan_results     - per-host/per-port findings for a scan
    vulnerabilities  - NSE script / CVE findings tied to a scan_result
    reports          - generated report file metadata
    logs             - application audit/event log
"""

from datetime import datetime, timezone
from flask_login import UserMixin
from werkzeug.security import generate_password_hash, check_password_hash

from backend.extensions import db


def utcnow():
    return datetime.now(timezone.utc)


class User(UserMixin, db.Model):
    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(64), unique=True, nullable=False, index=True)
    email = db.Column(db.String(120), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(255), nullable=False)
    is_active_flag = db.Column("is_active", db.Boolean, default=True, nullable=False)
    is_admin = db.Column(db.Boolean, default=False, nullable=False)
    dark_mode = db.Column(db.Boolean, default=False, nullable=False)
    created_at = db.Column(db.DateTime, default=utcnow, nullable=False)
    last_login_at = db.Column(db.DateTime, nullable=True)

    scans = db.relationship("Scan", backref="user", lazy="dynamic",
                             cascade="all, delete-orphan")

    def set_password(self, raw_password: str) -> None:
        self.password_hash = generate_password_hash(raw_password, method="pbkdf2:sha256:600000")

    def check_password(self, raw_password: str) -> bool:
        return check_password_hash(self.password_hash, raw_password)

    @property
    def is_active(self):  # Flask-Login expects `is_active`
        return self.is_active_flag

    def __repr__(self):
        return f"<User {self.username}>"


class Scan(db.Model):
    __tablename__ = "scans"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)

    target = db.Column(db.String(255), nullable=False, index=True)
    profile = db.Column(db.String(50), nullable=False)          # e.g. "basic", "vuln"
    nmap_command = db.Column(db.String(500), nullable=False)     # exact args used (auditable)

    status = db.Column(db.String(20), default="pending", nullable=False)
    # pending | running | completed | failed

    started_at = db.Column(db.DateTime, default=utcnow, nullable=False)
    completed_at = db.Column(db.DateTime, nullable=True)

    raw_xml_path = db.Column(db.String(500), nullable=True)
    error_message = db.Column(db.Text, nullable=True)

    os_name = db.Column(db.String(255), nullable=True)
    os_accuracy = db.Column(db.Integer, nullable=True)

    overall_risk = db.Column(db.String(20), nullable=True)  # Critical/High/Medium/Low/Info

    results = db.relationship("ScanResult", backref="scan", lazy="dynamic",
                               cascade="all, delete-orphan")
    reports = db.relationship("Report", backref="scan", lazy="dynamic",
                               cascade="all, delete-orphan")

    def __repr__(self):
        return f"<Scan {self.id} target={self.target} profile={self.profile}>"


class ScanResult(db.Model):
    __tablename__ = "scan_results"

    id = db.Column(db.Integer, primary_key=True)
    scan_id = db.Column(db.Integer, db.ForeignKey("scans.id"), nullable=False, index=True)

    host = db.Column(db.String(255), nullable=False)
    port = db.Column(db.Integer, nullable=True)
    protocol = db.Column(db.String(10), nullable=True)   # tcp/udp
    state = db.Column(db.String(20), nullable=True)       # open/closed/filtered
    service = db.Column(db.String(100), nullable=True)
    product = db.Column(db.String(150), nullable=True)
    version = db.Column(db.String(150), nullable=True)
    extra_info = db.Column(db.String(255), nullable=True)

    vulnerabilities = db.relationship("Vulnerability", backref="scan_result",
                                       lazy="dynamic", cascade="all, delete-orphan")

    def __repr__(self):
        return f"<ScanResult host={self.host} port={self.port} state={self.state}>"


class Vulnerability(db.Model):
    __tablename__ = "vulnerabilities"

    id = db.Column(db.Integer, primary_key=True)
    scan_result_id = db.Column(db.Integer, db.ForeignKey("scan_results.id"),
                                nullable=False, index=True)

    script_id = db.Column(db.String(100), nullable=True)   # e.g. "vulners", "http-enum"
    title = db.Column(db.String(255), nullable=False)
    description = db.Column(db.Text, nullable=True)
    cve_id = db.Column(db.String(30), nullable=True, index=True)
    cvss_score = db.Column(db.Float, nullable=True)
    risk_level = db.Column(db.String(20), nullable=False, default="Info")
    # Critical | High | Medium | Low | Info
    recommendation = db.Column(db.Text, nullable=True)

    def __repr__(self):
        return f"<Vulnerability {self.title} risk={self.risk_level}>"


class Report(db.Model):
    __tablename__ = "reports"

    id = db.Column(db.Integer, primary_key=True)
    scan_id = db.Column(db.Integer, db.ForeignKey("scans.id"), nullable=False, index=True)

    format = db.Column(db.String(10), nullable=False)   # txt/xml/html/pdf
    file_path = db.Column(db.String(500), nullable=False)
    generated_at = db.Column(db.DateTime, default=utcnow, nullable=False)

    def __repr__(self):
        return f"<Report scan_id={self.scan_id} format={self.format}>"


class Log(db.Model):
    __tablename__ = "logs"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=True, index=True)
    action = db.Column(db.String(100), nullable=False)     # e.g. "LOGIN", "SCAN_STARTED"
    details = db.Column(db.Text, nullable=True)
    ip_address = db.Column(db.String(45), nullable=True)
    created_at = db.Column(db.DateTime, default=utcnow, nullable=False)

    def __repr__(self):
        return f"<Log {self.action} user_id={self.user_id}>"
