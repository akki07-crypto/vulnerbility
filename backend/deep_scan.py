import asyncio
import aiohttp
import socket
import logging
import datetime
from urllib.parse import urlparse, urljoin
from bs4 import BeautifulSoup

from scanner.quick_checks import run_quick_scan_internal, QuickChecksScanner
from scanner.cms_detect import detect_cms, CMSDetector
from scanner.waf_detect import detect_waf, WAFDetector
from scanner.leak_detect import check_error_leakage, LeakDetector
from scanner.confidence import calculate_confidence, ConfidenceAnalyzer
from scanner.rate_limiter import RateLimiter

logger = logging.getLogger(__name__)

limiter = RateLimiter(max_requests_per_second=25, max_concurrent=12)
COMMON_PORTS = [21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995, 1723, 3306, 3389, 5432, 27017]

async def scan_ports(host):
    open_ports = []
    sem = asyncio.Semaphore(10)
    async def check(p):
        async with sem:
            try:
                _, writer = await asyncio.wait_for(asyncio.open_connection(host, p), timeout=1.5)
                writer.close()
                await writer.wait_closed()
                return p
            except Exception:
                return None
    tasks = [check(p) for p in COMMON_PORTS]
    results = await asyncio.gather(*tasks)
    return [p for p in results if p]

async def check_sensitive_files_deep(session, url):
    findings = []
    paths = ['.env', '.env.local', '.git/config', '.htaccess', '.htpasswd', 'backup.zip', 'backup.sql', 'config.php', 
             'wp-config.php', 'settings.py', 'secrets.json', 'credentials.json', 'id_rsa', 'web.config', 'Dockerfile']
    for path in paths:
        test_url = url.rstrip('/') + '/' + path.lstrip('/')
        try:
            resp = await limiter.limited_request(session, 'HEAD', test_url, timeout=3)
            if isinstance(resp, aiohttp.ClientResponse) and resp.status in [200, 403]:
                findings.append({
                    'finding_name': 'Sensitive File Exposed (Deep)',
                    'severity': 'Critical',
                    'description': f"/{path.lstrip('/')} accessible (Status: {resp.status}).",
                    'recommendation': "Remove or restrict public web access to configuration and backup files."
                })
        except Exception:
            pass
    return findings

async def run_deep_scan_async(url):
    findings = []
    host = urlparse(url).hostname or url
    
    # 1. Quick Scan results
    quick_findings = await run_quick_scan_internal(url)
    findings.extend(quick_findings)
    
    async with aiohttp.ClientSession() as session:
        # 2. Port Scan
        ports = await scan_ports(host)
        if ports:
            sev = 'High' if any(p in [21, 22, 23, 3306, 3389] for p in ports) else 'Medium'
            findings.append({
                'finding_name': 'Open Ports Detected',
                'severity': sev,
                'description': f"Open network ports detected: {ports}",
                'recommendation': "Close unnecessary open ports using host/cloud firewalls."
            })
        
        # 3. Deep Sensitive Files
        deep_files = await check_sensitive_files_deep(session, url)
        findings.extend(deep_files)
        
        # 4. CMS Detection
        cms = await detect_cms(session, url)
        findings.extend(cms)
        
        # 5. WAF Detection
        waf = await detect_waf(session, url)
        findings.extend(waf)
        
        # 6. Error Leakage
        leak = await check_error_leakage(session, url)
        findings.extend(leak)
        
        # 7. Server CVE Check
        try:
            async with session.get(url, timeout=5) as r:
                server = r.headers.get('Server', '')
                if 'Apache' in server and '2.4' in server:
                    findings.append({
                        'finding_name': 'CVE-2021-41773 (Apache)',
                        'severity': 'Critical',
                        'description': f"Server header: {server}. Known path traversal vulnerability.",
                        'recommendation': "Upgrade Apache HTTP Server to version 2.4.50 or higher."
                    })
                elif 'nginx' in server.lower() and '1.18' in server:
                    findings.append({
                        'finding_name': 'CVE-2021-23017 (Nginx)',
                        'severity': 'High',
                        'description': f"Server header: {server}. Known 1-byte memory overwrite vulnerability.",
                        'recommendation': "Upgrade Nginx to version 1.20.1 or higher."
                    })
        except Exception:
            pass
    
    # Apply Confidence Filtering
    findings = [calculate_confidence(f) for f in findings]
    return findings

def run_deep_scan_sync(url, user_id, scan_id, db_engine):
    from models import db, ScanHistory, Finding
    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    try:
        findings = loop.run_until_complete(run_deep_scan_async(url))
        summary = {}
        for f in findings:
            sev = f.get('severity', 'Low')
            summary[sev] = summary.get(sev, 0) + 1
        
        with db_engine.app_context():
            scan = db.session.get(ScanHistory, scan_id)
            if scan:
                scan.summary = summary
                for f in findings:
                    finding = Finding(
                        scan_history_id=scan_id,
                        finding_name=f.get('finding_name'),
                        title=f.get('finding_name'),
                        severity=f.get('severity', 'Low'),
                        description=f.get('description'),
                        recommendation=f.get('recommendation'),
                        confidence=f.get('confidence', 70)
                    )
                    db.session.add(finding)
                db.session.commit()
        return {"status": "completed", "count": len(findings)}
    except Exception as e:
        with db_engine.app_context():
            scan = db.session.get(ScanHistory, scan_id)
            if scan:
                scan.summary = {"error": str(e)}
                db.session.commit()
        return {"status": "failed", "error": str(e)}
    finally:
        loop.close()

class DeepScanEngine:
    """
    Deep Scan Orchestrator Engine for background task compatibility.
    """

    def __init__(self, scan_id, target_url, scan_type='deep', app_context=None):
        self.scan_id = scan_id
        self.target_url = target_url.rstrip('/') if target_url.startswith(('http://', 'https://')) else 'http://' + target_url.rstrip('/')
        self.scan_type = scan_type
        self.app_context = app_context

    def run(self):
        from models import db, Scan, Finding
        
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        try:
            if self.app_context:
                with self.app_context():
                    scan = db.session.get(Scan, self.scan_id)
                    if scan:
                        scan.status = 'running'
                        scan.progress = 10
                        db.session.commit()

            findings = loop.run_until_complete(run_deep_scan_async(self.target_url))

            if self.app_context:
                with self.app_context():
                    scan = db.session.get(Scan, self.scan_id)
                    if scan:
                        critical_count = sum(1 for f in findings if f.get('severity') == 'Critical')
                        high_count = sum(1 for f in findings if f.get('severity') == 'High')
                        med_count = sum(1 for f in findings if f.get('severity') == 'Medium')
                        
                        risk_score = min(10.0, critical_count * 3.0 + high_count * 2.0 + med_count * 1.0 + 0.5)
                        scan.risk_score = risk_score
                        scan.status = 'completed'
                        scan.progress = 100
                        scan.completed_at = datetime.datetime.utcnow()

                        for f in findings:
                            finding = Finding(
                                scan_id=self.scan_id,
                                finding_name=f.get('finding_name'),
                                title=f.get('finding_name'),
                                vulnerability_type=f.get('finding_name'),
                                severity=f.get('severity', 'LOW').upper(),
                                confidence=f.get('confidence', 70),
                                confidence_score=f.get('confidence', 70),
                                description=f.get('description'),
                                remediation=f.get('recommendation'),
                                recommendation=f.get('recommendation'),
                                url=self.target_url
                            )
                            db.session.add(finding)
                        db.session.commit()
        except Exception as e:
            logger.exception(f"Scan ID {self.scan_id} failed: {e}")
            if self.app_context:
                with self.app_context():
                    scan = db.session.get(Scan, self.scan_id)
                    if scan:
                        scan.status = 'failed'
                        scan.error_message = str(e)
                        db.session.commit()
        finally:
            loop.close()
