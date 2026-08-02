import datetime
from flask_sqlalchemy import SQLAlchemy

db = SQLAlchemy()

class User(db.Model):
    __tablename__ = 'users'

    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    password_hash = db.Column(db.String(200), nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.datetime.utcnow)

    scans = db.relationship('ScanHistory', backref='user', lazy=True)

    def to_dict(self):
        return {
            'id': self.id,
            'username': self.username,
            'created_at': self.created_at.isoformat() if self.created_at else None
        }

class ScanHistory(db.Model):
    __tablename__ = 'scan_history'

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=True)
    target_url = db.Column(db.String(500), nullable=False)
    timestamp = db.Column(db.DateTime, default=datetime.datetime.utcnow)
    scan_type = db.Column(db.String(20), default='quick')
    confirmed_ownership = db.Column(db.Boolean, default=False)
    summary = db.Column(db.JSON, nullable=True)
    deep_scan_data = db.Column(db.JSON, nullable=True)

    findings = db.relationship('Finding', backref='scan_history', lazy=True, cascade="all, delete-orphan")

    def to_dict(self):
        return {
            'id': self.id,
            'user_id': self.user_id,
            'target_url': self.target_url,
            'timestamp': self.timestamp.isoformat() if self.timestamp else None,
            'scan_type': self.scan_type,
            'confirmed_ownership': self.confirmed_ownership,
            'summary': self.summary,
            'deep_scan_data': self.deep_scan_data,
            'findings_count': len(self.findings) if self.findings else 0
        }

class Scan(db.Model):
    __tablename__ = 'scans'

    id = db.Column(db.Integer, primary_key=True)
    target_url = db.Column(db.String(512), nullable=False)
    scan_type = db.Column(db.String(50), default='quick')
    status = db.Column(db.String(50), default='pending')
    progress = db.Column(db.Integer, default=0)
    risk_score = db.Column(db.Float, default=0.0)
    waf_detected = db.Column(db.String(255), nullable=True)
    cms_detected = db.Column(db.String(255), nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.datetime.utcnow)
    completed_at = db.Column(db.DateTime, nullable=True)
    error_message = db.Column(db.Text, nullable=True)

    findings = db.relationship('Finding', backref='scan', lazy=True, cascade="all, delete-orphan", foreign_keys='Finding.scan_id')
    reports = db.relationship('Report', backref='scan', lazy=True, cascade="all, delete-orphan")

    def to_dict(self):
        return {
            'id': self.id,
            'target_url': self.target_url,
            'scan_type': self.scan_type,
            'status': self.status,
            'progress': self.progress,
            'risk_score': round(self.risk_score or 0.0, 1),
            'waf_detected': self.waf_detected or "None",
            'cms_detected': self.cms_detected or "None",
            'created_at': self.created_at.isoformat() if self.created_at else None,
            'completed_at': self.completed_at.isoformat() if self.completed_at else None,
            'error_message': self.error_message,
            'findings_count': len(self.findings) if self.findings else 0
        }

class Finding(db.Model):
    __tablename__ = 'findings'

    id = db.Column(db.Integer, primary_key=True)
    scan_id = db.Column(db.Integer, db.ForeignKey('scans.id'), nullable=True)
    scan_history_id = db.Column(db.Integer, db.ForeignKey('scan_history.id'), nullable=True)
    
    finding_name = db.Column(db.String(100), nullable=True)
    title = db.Column(db.String(255), nullable=True)
    vulnerability_type = db.Column(db.String(100), nullable=True)
    severity = db.Column(db.String(20), nullable=False)
    confidence = db.Column(db.Integer, default=70)
    confidence_score = db.Column(db.Integer, default=50)
    description = db.Column(db.Text, nullable=True)
    recommendation = db.Column(db.Text, nullable=True)
    evidence = db.Column(db.Text, nullable=True)
    remediation = db.Column(db.Text, nullable=True)
    cwe_id = db.Column(db.String(50), nullable=True)
    url = db.Column(db.String(512), nullable=True)
    param = db.Column(db.String(100), nullable=True)
    fix_detail = db.Column(db.JSON, nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.datetime.utcnow)

    def to_dict(self):
        return {
            'id': self.id,
            'scan_id': self.scan_id,
            'scan_history_id': self.scan_history_id,
            'finding_name': self.finding_name or self.title,
            'title': self.title or self.finding_name,
            'vulnerability_type': self.vulnerability_type or self.finding_name,
            'severity': self.severity,
            'confidence': self.confidence,
            'confidence_score': self.confidence_score,
            'description': self.description,
            'recommendation': self.recommendation or self.remediation,
            'evidence': self.evidence,
            'remediation': self.remediation or self.recommendation,
            'cwe_id': self.cwe_id,
            'url': self.url,
            'param': self.param,
            'fix_detail': self.fix_detail,
            'created_at': self.created_at.isoformat() if self.created_at else None
        }

class Report(db.Model):
    __tablename__ = 'reports'

    id = db.Column(db.Integer, primary_key=True)
    scan_id = db.Column(db.Integer, db.ForeignKey('scans.id'), nullable=False)
    file_path = db.Column(db.String(512), nullable=False)
    format = db.Column(db.String(10), default='html')
    created_at = db.Column(db.DateTime, default=datetime.datetime.utcnow)

    def to_dict(self):
        return {
            'id': self.id,
            'scan_id': self.scan_id,
            'file_path': self.file_path,
            'format': self.format,
            'created_at': self.created_at.isoformat() if self.created_at else None
        }
