from urllib.parse import urljoin
import logging

logger = logging.getLogger(__name__)

# List of common sensitive files and path leaks to scan
SENSITIVE_PATHS = [
    {
        "path": "/.env",
        "title": "Exposed Environment Configuration File (.env)",
        "type": "Information Leakage",
        "severity": "CRITICAL",
        "cwe": "CWE-538",
        "remediation": "Block public access to .env files via web server configuration (Nginx/Apache) or move .env outside web root.",
        "signatures": ["DB_PASSWORD", "APP_SECRET", "SECRET_KEY", "AWS_ACCESS_KEY_ID", "DATABASE_URL"]
    },
    {
        "path": "/.git/HEAD",
        "title": "Exposed Git Repository Metadata (.git/HEAD)",
        "type": "Information Leakage",
        "severity": "HIGH",
        "cwe": "CWE-538",
        "remediation": "Restrict access to .git directories or remove git folder from production deployments.",
        "signatures": ["refs/heads/", "ref: refs/"]
    },
    {
        "path": "/.gitignore",
        "title": "Exposed GitIgnore File (.gitignore)",
        "type": "Information Leakage",
        "severity": "LOW",
        "cwe": "CWE-200",
        "remediation": "Prevent web server from serving dot-files.",
        "signatures": ["node_modules", "*.log", ".env"]
    },
    {
        "path": "/config.json",
        "title": "Exposed Application Configuration (config.json)",
        "type": "Information Leakage",
        "severity": "HIGH",
        "cwe": "CWE-200",
        "remediation": "Ensure configuration files containing internal architecture details are not publicly accessible.",
        "signatures": ["{", "db", "password", "api_key", "secret"]
    },
    {
        "path": "/backup.sql",
        "title": "Exposed Database Backup File (backup.sql)",
        "type": "Information Leakage",
        "severity": "CRITICAL",
        "cwe": "CWE-538",
        "remediation": "Immediately remove database dump files from web-accessible directories.",
        "signatures": ["CREATE TABLE", "INSERT INTO", "DROP TABLE", "-- MySQL dump"]
    },
    {
        "path": "/phpinfo.php",
        "title": "Exposed PHP Information Page (phpinfo.php)",
        "type": "Information Leakage",
        "severity": "MEDIUM",
        "cwe": "CWE-200",
        "remediation": "Remove phpinfo() scripts from production environment.",
        "signatures": ["<title>phpinfo()</title>", "PHP Version", "System", "Build Date"]
    },
    {
        "path": "/swagger-ui.html",
        "title": "Exposed Swagger API Documentation",
        "type": "Information Leakage",
        "severity": "LOW",
        "cwe": "CWE-200",
        "remediation": "Restrict API documentation access in production or require authentication.",
        "signatures": ["swagger-ui", "Swagger UI", "swagger-section"]
    },
    {
        "path": "/robots.txt",
        "title": "Robots.txt Information Disclosure",
        "type": "Information Leakage",
        "severity": "INFO",
        "cwe": "CWE-200",
        "remediation": "Review Disallow directives to ensure secret admin or API endpoints are not exposed.",
        "signatures": ["Disallow:", "User-agent:"]
    }
]

async def check_error_leakage(session, url):
    """
    Asynchronously checks for stack trace disclosure or database error leaks on invalid requests.
    """
    findings = []
    test_url = url.rstrip('/') + "/non_existent_page_err_test_123'\""
    try:
        async with session.get(test_url, timeout=5) as r:
            text = await r.text()
            error_keywords = ['Traceback (most recent call last)', 'Fatal error:', 'Unhandled Exception',
                              'SyntaxError:', 'SQLAlchemyError', 'org.hibernate.exception']
            for kw in error_keywords:
                if kw in text:
                    findings.append({
                        'finding_name': 'Verbose Error Disclosure',
                        'severity': 'Medium',
                        'description': f"Application exposed raw exception traces or debug errors when requesting invalid route ({kw}).",
                        'recommendation': "Disable verbose debug modes in production and implement custom 404/500 error pages."
                    })
                    break
    except Exception as e:
        logger.debug(f"Error leakage check failed for {url}: {e}")

    return findings

class LeakDetector:
    """
    Scans targets for sensitive file disclosure and header information leakage.
    """

    @classmethod
    def scan_sensitive_files(cls, rate_limiter, base_url):
        findings = []
        baseline_url = urljoin(base_url, "/non_existent_page_xyz_9988.html")
        baseline_res = None
        try:
            baseline_res = rate_limiter.get(baseline_url)
        except Exception as e:
            logger.debug(f"Baseline check failed: {e}")

        soft_404 = False
        if baseline_res and baseline_res.status_code == 200:
            soft_404 = True

        for item in SENSITIVE_PATHS:
            target_file_url = urljoin(base_url, item["path"])
            try:
                res = rate_limiter.get(target_file_url)
                if res and res.status_code == 200 and not soft_404:
                    body_content = res.text
                    signature_matched = any(sig in body_content for sig in item["signatures"])
                    
                    if signature_matched:
                        findings.append({
                            "title": item["title"],
                            "vulnerability_type": item["type"],
                            "severity": item["severity"],
                            "confidence": "HIGH",
                            "confidence_score": 90,
                            "description": f"The sensitive file at '{item['path']}' is publicly accessible.",
                            "evidence": f"URL: {target_file_url}\nStatus Code: {res.status_code}",
                            "remediation": item["remediation"],
                            "cwe_id": item["cwe"],
                            "url": target_file_url,
                            "param": item["path"]
                        })
            except Exception as e:
                logger.debug(f"Leak scan error for {target_file_url}: {e}")

        return findings

    @classmethod
    def scan_header_leaks(cls, response, base_url):
        findings = []
        if response is None or not hasattr(response, 'headers'):
            return findings

        headers = response.headers

        server_header = headers.get('Server', '')
        if server_header and any(char.isdigit() for char in server_header):
            findings.append({
                "title": "Verbose Server Header Information Disclosure",
                "vulnerability_type": "Information Leakage",
                "severity": "LOW",
                "confidence": "HIGH",
                "confidence_score": 95,
                "description": f"The server is disclosing its exact software version in the 'Server' header ('{server_header}').",
                "evidence": f"Server: {server_header}",
                "remediation": "Suppress server version details in web server configuration.",
                "cwe_id": "CWE-200",
                "url": base_url,
                "param": "Server Header"
            })

        powered_by = headers.get('X-Powered-By', '')
        if powered_by:
            findings.append({
                "title": "X-Powered-By Header Disclosure",
                "vulnerability_type": "Information Leakage",
                "severity": "LOW",
                "confidence": "HIGH",
                "confidence_score": 95,
                "description": f"The server advertises technology backend using 'X-Powered-By' ('{powered_by}').",
                "evidence": f"X-Powered-By: {powered_by}",
                "remediation": "Disable X-Powered-By headers.",
                "cwe_id": "CWE-200",
                "url": base_url,
                "param": "X-Powered-By Header"
            })

        return findings
