import os
import asyncio
import json
import csv
from io import StringIO
from datetime import datetime

from flask import Flask, request, jsonify, Response, send_file
from flask_cors import CORS
from flask_jwt_extended import JWTManager, create_access_token, jwt_required, get_jwt_identity
from werkzeug.security import generate_password_hash, check_password_hash
from dotenv import load_dotenv

load_dotenv()

app = Flask(__name__)
app.config['SECRET_KEY'] = os.getenv('SECRET_KEY', 'vulnerability-finder-super-secret-key-2026')
app.config['JWT_SECRET_KEY'] = os.getenv('JWT_SECRET_KEY', 'your-super-secret-key-change-this')
app.config['SQLALCHEMY_DATABASE_URI'] = os.getenv('MYSQL_URL') or os.getenv('DATABASE_URL') or 'sqlite:///vulnerability_finder.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

from models import db, User, ScanHistory, Scan, Finding, Report
db.init_app(app)
jwt = JWTManager(app)
CORS(app)

limiter = Limiter(
    get_remote_address,
    app=app,
    default_limits=["200 per day", "50 per hour"],
    storage_uri="memory://"
)

with app.app_context():
    db.create_all()

from scanner.quick_checks import run_quick_scan_internal
from deep_scan import run_deep_scan_sync
from job_manager import run_async, get_job_status, job_manager
from report_generator import generate_html_report, generate_pdf_report, ReportGenerator
from celery_app import celery_app
from tasks import run_deep_scan_task

# ---------- ROUTES ----------

@app.route('/api/health', methods=['GET'])
def health():
    return jsonify({
        "status": "healthy",
        "service": "Vulnerability Finder Backend",
        "version": "1.0.0"
    }), 200

@app.route('/api/register', methods=['POST'])
def register():
    data = request.get_json() or {}
    username = data.get('username', '').strip()
    password = data.get('password', '')

    if not username or not password:
        return jsonify({"error": "Missing credentials"}), 400

    if db.session.query(User).filter_by(username=username).first():
        return jsonify({"error": "User already exists"}), 400

    user = User(
        username=username,
        password_hash=generate_password_hash(password)
    )
    db.session.add(user)
    db.session.commit()
    return jsonify({"message": "User created successfully", "user_id": user.id}), 201

@app.route('/api/login', methods=['POST'])
@limiter.limit("5 per minute")
def login():
    data = request.get_json() or {}
    username = data.get('username', '').strip()
    password = data.get('password', '')

    user = db.session.query(User).filter_by(username=username).first()
    if user and check_password_hash(user.password_hash, password):
        access_token = create_access_token(identity=str(user.id))
        return jsonify({"access_token": access_token, "username": user.username}), 200

    return jsonify({"error": "Invalid username or password"}), 401

@app.route('/api/scan', methods=['POST'])
@jwt_required(optional=True)
@limiter.limit("10 per minute")
def scan():
    data = request.get_json() or {}
    url = data.get('url') or data.get('target_url')
    scan_type = data.get('scan_type', 'quick').lower()
    confirmed = data.get('confirmed', True)

    if not url:
        return jsonify({"error": "URL required"}), 400

    current_user_id = get_jwt_identity()
    user_id_int = int(current_user_id) if current_user_id else None

    # Create ScanHistory record
    scan_record = ScanHistory(
        user_id=user_id_int,
        target_url=url,
        scan_type=scan_type,
        confirmed_ownership=confirmed,
        summary={}
    )
    db.session.add(scan_record)
    db.session.commit()
    scan_id = scan_record.id

    if scan_type == 'quick':
        # FIXED: Use explicit event loop like test_scanner.py to prevent loop context conflicts
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        try:
            findings = loop.run_until_complete(run_quick_scan_internal(url))
        finally:
            loop.close()

        summary = {}
        for f in findings:
            sev = f.get('severity', 'Low')
            summary[sev] = summary.get(sev, 0) + 1

        for f in findings:
            finding = Finding(
                scan_history_id=scan_id,
                finding_name=f.get('finding_name'),
                title=f.get('finding_name'),
                severity=f.get('severity', 'Low'),
                description=f.get('description'),
                recommendation=f.get('recommendation'),
                confidence=f.get('confidence', 70),
                fix_detail=f.get('fix_detail')
            )
            db.session.add(finding)

        scan_record.summary = summary
        db.session.commit()
        return jsonify({
            "scan_id": scan_id,
            "summary": summary,
            "findings": findings
        }), 200

    else:
        # Enqueue Celery task
        task = run_deep_scan_task.delay(url, user_id_int, scan_id)
        return jsonify({
            "job_id": task.id,
            "scan_id": scan_id,
            "status": "queued"
        }), 202

@app.route('/api/scan/status/<task_id>', methods=['GET'])
@jwt_required(optional=True)
def scan_status(task_id):
    from celery.result import AsyncResult
    task = AsyncResult(task_id, app=celery_app)
    response = {'status': task.state}
    
    if task.state == 'SUCCESS':
        response['status'] = 'completed'
        response['result'] = task.result
    elif task.state == 'FAILURE':
        response['status'] = 'failed'
        response['error'] = str(task.result)
    elif task.state == 'PENDING':
        response['status'] = 'queued'
    elif task.state == 'STARTED':
        response['status'] = 'running'
    
    return jsonify(response), 200

@app.route('/api/scans', methods=['GET'])
@jwt_required(optional=True)
def list_user_scans():
    current_user_id = get_jwt_identity()
    if current_user_id:
        scans = ScanHistory.query.filter_by(user_id=int(current_user_id)).order_by(ScanHistory.timestamp.desc()).all()
    else:
        scans = ScanHistory.query.order_by(ScanHistory.timestamp.desc()).limit(50).all()

    return jsonify({
        "count": len(scans),
        "scans": [s.to_dict() for s in scans]
    }), 200

@app.route('/api/report/<int:scan_id>', methods=['GET'])
@app.route('/api/report/<int:scan_id>/html', methods=['GET'])
@jwt_required(optional=True)
def get_report(scan_id):
    scan = db.session.get(ScanHistory, scan_id) or db.session.get(Scan, scan_id)
    if not scan:
        return jsonify({"error": "Scan record not found"}), 404

    current_user_id = get_jwt_identity()
    if hasattr(scan, 'user_id') and scan.user_id and current_user_id:
        if scan.user_id != int(current_user_id):
            return jsonify({"error": "Unauthorized access to report"}), 403

    findings = Finding.query.filter((Finding.scan_history_id == scan_id) | (Finding.scan_id == scan_id)).all()
    f_list = [f.to_dict() for f in findings]

    target_url = getattr(scan, 'target_url', 'Unknown')
    timestamp_str = scan.timestamp.strftime("%Y-%m-%d %H:%M:%S") if hasattr(scan, 'timestamp') and scan.timestamp else datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S")
    summary_data = getattr(scan, 'summary', {}) or {}

    html = generate_html_report(scan_id, target_url, timestamp_str, f_list, summary_data)
    return Response(html, mimetype='text/html')

@app.route('/api/report/<int:scan_id>/json', methods=['GET'])
@jwt_required(optional=True)
def get_report_json(scan_id):
    scan = db.session.get(ScanHistory, scan_id) or db.session.get(Scan, scan_id)
    if not scan:
        return jsonify({"error": "Scan record not found"}), 404

    current_user_id = get_jwt_identity()
    if hasattr(scan, 'user_id') and scan.user_id and current_user_id:
        if scan.user_id != int(current_user_id):
            return jsonify({"error": "Unauthorized access to report"}), 403

    findings = Finding.query.filter((Finding.scan_history_id == scan_id) | (Finding.scan_id == scan_id)).all()
    target_url = getattr(scan, 'target_url', 'Unknown')
    timestamp_iso = scan.timestamp.isoformat() if hasattr(scan, 'timestamp') and scan.timestamp else datetime.utcnow().isoformat()
    summary_data = getattr(scan, 'summary', {}) or {}

    data = {
        "scan_id": scan_id,
        "target": target_url,
        "timestamp": timestamp_iso,
        "summary": summary_data,
        "findings": [
            {
                "name": f.finding_name or f.title,
                "severity": f.severity,
                "description": f.description,
                "recommendation": f.recommendation or f.remediation,
                "confidence": f.confidence,
                "fix_detail": f.fix_detail
            } for f in findings
        ]
    }
    return Response(json.dumps(data, indent=2), mimetype='application/json')

@app.route('/api/report/<int:scan_id>/csv', methods=['GET'])
@jwt_required(optional=True)
def get_report_csv(scan_id):
    scan = db.session.get(ScanHistory, scan_id) or db.session.get(Scan, scan_id)
    if not scan:
        return jsonify({"error": "Scan record not found"}), 404

    current_user_id = get_jwt_identity()
    if hasattr(scan, 'user_id') and scan.user_id and current_user_id:
        if scan.user_id != int(current_user_id):
            return jsonify({"error": "Unauthorized access to report"}), 403

    findings = Finding.query.filter((Finding.scan_history_id == scan_id) | (Finding.scan_id == scan_id)).all()
    si = StringIO()
    writer = csv.DictWriter(si, fieldnames=['finding_name', 'severity', 'description', 'recommendation'])
    writer.writeheader()
    for f in findings:
        writer.writerow({
            'finding_name': f.finding_name or f.title,
            'severity': f.severity,
            'description': f.description,
            'recommendation': f.recommendation or f.remediation
        })

@app.route('/api/report/<int:scan_id>/pdf', methods=['GET'])
@jwt_required(optional=True)
def get_report_pdf(scan_id):
    scan = db.session.get(ScanHistory, scan_id) or db.session.get(Scan, scan_id)
    if not scan:
        return jsonify({"error": "Scan record not found"}), 404

    current_user_id = get_jwt_identity()
    if hasattr(scan, 'user_id') and scan.user_id and current_user_id:
        if scan.user_id != int(current_user_id):
            return jsonify({"error": "Unauthorized access to report"}), 403

    findings = Finding.query.filter((Finding.scan_history_id == scan_id) | (Finding.scan_id == scan_id)).all()
    f_list = [f.to_dict() for f in findings]
    target_url = getattr(scan, 'target_url', 'Unknown')
    timestamp_str = scan.timestamp.strftime("%Y-%m-%d %H:%M:%S") if hasattr(scan, 'timestamp') and scan.timestamp else datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S")
    summary_data = getattr(scan, 'summary', {}) or {}

    pdf_bytes = generate_pdf_report(scan_id, target_url, timestamp_str, f_list, summary_data)
    return Response(
        pdf_bytes,
        mimetype='application/pdf',
        headers={"Content-Disposition": f"attachment;filename=scan_{scan_id}.pdf"}
    )


if __name__ == '__main__':
    port = int(os.getenv('PORT', 5000))
    host = os.getenv('HOST', '0.0.0.0')
    print(f"Starting Vulnerability Finder App on http://{host}:{port}")
    app.run(debug=True, host=host, port=port)
