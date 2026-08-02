from celery_app import celery_app
import asyncio
from deep_scan import run_deep_scan_async
from models import db, ScanHistory, Finding
import traceback

@celery_app.task(bind=True, max_retries=3)
def run_deep_scan_task(self, url, user_id, scan_id):
    """Celery task for deep scanning."""
    try:
        # Run the async scanner
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        findings = loop.run_until_complete(run_deep_scan_async(url))
        loop.close()
        
        # Save results to database (using Flask app context)
        from app import app as flask_app
        with flask_app.app_context():
            scan = ScanHistory.query.get(scan_id)
            if not scan:
                return {"status": "failed", "error": "Scan not found"}
            
            # Build summary
            summary = {}
            for f in findings:
                sev = f.get('severity', 'Low')
                summary[sev] = summary.get(sev, 0) + 1
            
            # Save findings
            for f in findings:
                finding = Finding(
                    scan_history_id=scan_id,
                    finding_name=f.get('finding_name', 'Unknown'),
                    severity=f.get('severity', 'Low'),
                    description=f.get('description', ''),
                    recommendation=f.get('recommendation', ''),
                    fix_detail=f.get('fix_detail', {}),
                    confidence=f.get('confidence', 70)
                )
                db.session.add(finding)
            
            # Update scan summary
            scan.summary = summary
            db.session.commit()
        
        return {"status": "completed", "findings_count": len(findings)}
    
    except Exception as e:
        # Log error and retry (max 3 times)
        error_msg = traceback.format_exc()
        print(f"Task failed: {e}\n{error_msg}")
        
        # Retry with exponential backoff
        self.retry(exc=e, countdown=60 * (self.request.retries + 1))
        
        # If retries exhausted, update scan status
        from app import app as flask_app
        with flask_app.app_context():
            scan = ScanHistory.query.get(scan_id)
            if scan:
                scan.summary = {"error": str(e)}
                db.session.commit()
        
        return {"status": "failed", "error": str(e)}
