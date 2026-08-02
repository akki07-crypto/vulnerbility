import ssl
import socket
import re
import asyncio
from datetime import datetime
from urllib.parse import urlparse, urljoin
from bs4 import BeautifulSoup
import logging
from scanner.confidence import ConfidenceAnalyzer

logger = logging.getLogger(__name__)

import os
import json
from scanner.confidence import load_detailed_fix, calculate_confidence
from .csrf_check import check_csrf
from .time_based_sqli import check_time_based_sqli
from .stored_xss import check_stored_xss

def get_fix(name):
    # Try loading from fix_recommendations.json first
    json_path = os.path.join(os.path.dirname(__file__), '..', 'fix_recommendations.json')
    detailed = load_detailed_fix(name)
    if detailed:
        return {
            "severity": detailed.get("severity", "Medium"),
            "fix": detailed.get("steps", ["Manually review security parameters."])[0],
            "fix_detail": detailed
        }

    fixes = {
        "Missing CSP": {"severity": "High", "fix": "Add Content-Security-Policy header."},
        "Missing HSTS": {"severity": "High", "fix": "Add Strict-Transport-Security header."},
        "Missing XFO": {"severity": "Medium", "fix": "Add X-Frame-Options: DENY."},
        "Missing X-CTO": {"severity": "Medium", "fix": "Add X-Content-Type-Options: nosniff."},
        "Missing Referrer": {"severity": "Low", "fix": "Add Referrer-Policy header."},
        "SSL Expired": {"severity": "High", "fix": "Renew SSL certificate."},
        "SSL Weak": {"severity": "High", "fix": "Use TLS 1.2+ only."},
        "Cookie Secure": {"severity": "Medium", "fix": "Add Secure flag to cookies."},
        "Cookie HttpOnly": {"severity": "Medium", "fix": "Add HttpOnly flag to cookies."},
        "Sensitive File": {"severity": "Critical", "fix": "Remove exposed file."},
        "Directory Listing": {"severity": "Medium", "fix": "Disable directory listing."},
        "CORS Open": {"severity": "High", "fix": "Restrict Access-Control-Allow-Origin."},
        "XSS Reflection": {"severity": "High", "fix": "Implement output encoding."},
        "SQL Injection": {"severity": "Critical", "fix": "Use parameterized queries."},
        "Mixed Content": {"severity": "Medium", "fix": "Load all resources over HTTPS."},
        "Robots Exposed": {"severity": "Low", "fix": "Restrict sensitive paths in robots.txt."}
    }
    base = fixes.get(name, {"severity": "Low", "fix": "Manually review."})
    base["fix_detail"] = detailed or {}
    return base

async def run_quick_scan_internal(url):
    import aiohttp
    findings = []
    async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=12)) as session:
        # 1. Headers
        try:
            async with session.get(url, timeout=8) as resp:
                h = resp.headers
                checks = [('Content-Security-Policy', 'Missing CSP'), ('Strict-Transport-Security', 'Missing HSTS'), 
                          ('X-Frame-Options', 'Missing XFO'), ('X-Content-Type-Options', 'Missing X-CTO'), 
                          ('Referrer-Policy', 'Missing Referrer')]
                for key, name in checks:
                    if key not in h:
                        rec = get_fix(name)
                        findings.append({
                            'finding_name': name,
                            'severity': rec['severity'],
                            'description': f"{key} header missing.",
                            'recommendation': rec['fix'],
                            'fix_detail': rec.get('fix_detail', {})
                        })
                
                # Cookies
                for cookie in resp.cookies.values():
                    if not getattr(cookie, 'secure', True):
                        rec = get_fix("Cookie Secure")
                        findings.append({'finding_name': 'Cookie Missing Secure', 'severity': rec['severity'],
                                         'description': f"Cookie '{cookie.key}' lacks Secure.", 'recommendation': rec['fix'], 'fix_detail': rec.get('fix_detail', {})})
                    if not getattr(cookie, 'httponly', True):
                        rec = get_fix("Cookie HttpOnly")
                        findings.append({'finding_name': 'Cookie Missing HttpOnly', 'severity': rec['severity'],
                                         'description': f"Cookie '{cookie.key}' lacks HttpOnly.", 'recommendation': rec['fix'], 'fix_detail': rec.get('fix_detail', {})})
                
                # XSS Reflection
                test_url = url + ('&' if '?' in url else '?') + 'xss=<script>alert(1)</script>'
                try:
                    async with session.get(test_url, timeout=5) as r2:
                        html = await r2.text()
                        if '<script>alert(1)</script>' in html:
                            rec = get_fix("XSS Reflection")
                            findings.append({'finding_name': 'XSS Reflection', 'severity': rec['severity'],
                                             'description': "Input reflected unencoded.", 'recommendation': rec['fix'], 'fix_detail': rec.get('fix_detail', {})})
                except Exception: pass

                # SQLi Error based
                test_url2 = url + ('&' if '?' in url else '?') + "id=1'"
                try:
                    async with session.get(test_url2, timeout=5) as r3:
                        html = await r3.text()
                        if any(x in html for x in ['SQL syntax', 'MySQL', 'ORA-', 'PostgreSQL', 'SQLite']):
                            rec = get_fix("SQL Injection")
                            findings.append({'finding_name': 'SQL Injection (Error)', 'severity': rec['severity'],
                                             'description': "DB error messages detected.", 'recommendation': rec['fix'], 'fix_detail': rec.get('fix_detail', {})})
                except Exception: pass

                # Mixed Content
                if url.startswith('https'):
                    html = await resp.text()
                    http_links = re.findall(r'(src|href)=["\'](http://[^"\']+)["\']', html)
                    if http_links:
                        rec = get_fix("Mixed Content")
                        findings.append({'finding_name': 'Mixed Content', 'severity': rec['severity'],
                                         'description': f"HTTP resource found: {http_links[0][1]}", 'recommendation': rec['fix'], 'fix_detail': rec.get('fix_detail', {})})

        except Exception: pass

        # 2. SSL Check
        try:
            host = urlparse(url).hostname
            if host:
                ctx = ssl.create_default_context()
                with socket.create_connection((host, 443), timeout=5) as sock:
                    with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                        cert = ssock.getpeercert()
                        if cert and 'notAfter' in cert:
                            expiry = datetime.strptime(cert['notAfter'], '%b %d %H:%M:%S %Y %Z')
                            if expiry < datetime.now():
                                rec = get_fix("SSL Expired")
                                findings.append({'finding_name': 'SSL Expired', 'severity': rec['severity'],
                                                 'description': f"Expired on {cert['notAfter']}", 'recommendation': rec['fix'], 'fix_detail': rec.get('fix_detail', {})})
                        version = ssock.version()
                        if version in ['TLSv1.0', 'TLSv1.1']:
                            rec = get_fix("SSL Weak")
                            findings.append({'finding_name': 'SSL Weak Protocol', 'severity': rec['severity'],
                                             'description': f"Uses {version}", 'recommendation': rec['fix'], 'fix_detail': rec.get('fix_detail', {})})
        except Exception: pass

        # 3. Sensitive Files & Admin Paths
        all_paths = ['.env', '.git/config', '.htaccess', 'backup.zip', 'wp-config.php', 
                     '/admin', '/wp-admin', '/phpmyadmin', '/dashboard', '/uploads']
        tasks = []
        for path in all_paths:
            test_url = url.rstrip('/') + '/' + path.lstrip('/')
            tasks.append(session.head(test_url, timeout=3))
        responses = await asyncio.gather(*tasks, return_exceptions=True)
        for i, resp in enumerate(responses):
            if isinstance(resp, aiohttp.ClientResponse) and resp.status in [200, 403]:
                path = all_paths[i]
                if path in ['.env', '.git/config', '.htaccess', 'backup.zip', 'wp-config.php']:
                    rec = get_fix("Sensitive File")
                    findings.append({'finding_name': 'Sensitive File Exposed', 'severity': rec['severity'],
                                     'description': f"/{path.lstrip('/')} accessible (Status: {resp.status})", 'recommendation': rec['fix'], 'fix_detail': rec.get('fix_detail', {})})
                else:
                    findings.append({'finding_name': 'Admin Panel Detected', 'severity': 'Medium',
                                     'description': f"/{path.lstrip('/')} accessible.", 'recommendation': "Restrict IP access or add stronger auth.", 'fix_detail': {}})

        # 4. Directory Listing
        try:
            async with session.get(url.rstrip('/') + '/images/', timeout=5) as r:
                html = await r.text()
                if 'Index of /' in html or '[DIR]' in html:
                    rec = get_fix("Directory Listing")
                    findings.append({'finding_name': 'Directory Listing', 'severity': rec['severity'],
                                     'description': "/images/ is browsable.", 'recommendation': rec['fix'], 'fix_detail': rec.get('fix_detail', {})})
        except Exception: pass

        # 5. CORS
        try:
            async with session.get(url, headers={'Origin': 'https://evil.com'}, timeout=5) as r:
                if r.headers.get('Access-Control-Allow-Origin') in ['*', 'https://evil.com']:
                    rec = get_fix("CORS Open")
                    findings.append({'finding_name': 'CORS Misconfiguration', 'severity': rec['severity'],
                                     'description': "Allows untrusted origin.", 'recommendation': rec['fix'], 'fix_detail': rec.get('fix_detail', {})})
        except Exception: pass

        # 7. CSRF Check
        try:
            csrf_findings = await check_csrf(session, url)
            findings.extend(csrf_findings)
        except Exception: pass

        # 8. Time-based SQLi Check
        try:
            sqli_findings = await check_time_based_sqli(session, url)
            findings.extend(sqli_findings)
        except Exception: pass

        # 9. Stored/Reflected XSS Form Check
        try:
            xss_findings = await check_stored_xss(session, url)
            findings.extend(xss_findings)
        except Exception: pass

    # Apply confidence and severity adjustment dynamically
    for finding in findings:
        calculate_confidence(finding)

    return findings

class QuickChecksScanner:
    """
    Executes checks for 10 core basic web application security vulnerabilities.
    """

    @classmethod
    def run_all_checks(cls, rate_limiter, target_url):
        findings = []
        try:
            initial_res = rate_limiter.get(target_url)
        except Exception as e:
            logger.error(f"Failed to connect to target {target_url}: {e}")
            return findings

        if not initial_res:
            return findings

        findings.extend(cls.check_ssl_tls(target_url))
        findings.extend(cls.check_security_headers(initial_res, target_url))
        findings.extend(cls.check_clickjacking(initial_res, target_url))
        findings.extend(cls.check_cors(rate_limiter, target_url))
        findings.extend(cls.check_cookie_flags(initial_res, target_url))
        findings.extend(cls.check_directory_listing(rate_limiter, target_url))
        findings.extend(cls.check_reflected_xss(rate_limiter, target_url))
        findings.extend(cls.check_sql_injection(rate_limiter, target_url))
        findings.extend(cls.check_open_redirect(rate_limiter, target_url))
        findings.extend(cls.check_exposed_admin_portals(rate_limiter, target_url))

        return findings

    @staticmethod
    def check_ssl_tls(target_url):
        findings = []
        parsed = urlparse(target_url)
        if parsed.scheme == 'http':
            findings.append({
                "title": "Unencrypted HTTP Connection (Missing HTTPS)",
                "vulnerability_type": "Insecure Transport Layer",
                "severity": "HIGH",
                "confidence": "HIGH",
                "confidence_score": 100,
                "description": "The web application communicates over plain unencrypted HTTP. Data sent between client and server can be intercepted or modified by Man-In-The-Middle (MITM) attackers.",
                "evidence": f"Target scheme: {parsed.scheme}://",
                "remediation": "Enforce HTTPS by obtaining a TLS certificate (e.g. via Let's Encrypt) and redirecting all HTTP traffic to HTTPS.",
                "cwe_id": "CWE-319",
                "url": target_url,
                "param": "Protocol Scheme"
            })
        return findings

    @staticmethod
    def check_security_headers(response, target_url):
        findings = []
        headers = response.headers
        missing_headers = []
        if 'Strict-Transport-Security' not in headers and urlparse(target_url).scheme == 'https':
            missing_headers.append(('Strict-Transport-Security (HSTS)', 'Enforces browser HTTPS connection', 'CWE-523'))
        if 'X-Content-Type-Options' not in headers:
            missing_headers.append(('X-Content-Type-Options', 'Prevents MIME-sniffing attacks', 'CWE-693'))
        if 'Content-Security-Policy' not in headers:
            missing_headers.append(('Content-Security-Policy (CSP)', 'Mitigates XSS and data injection attacks', 'CWE-1021'))
        if 'Referrer-Policy' not in headers:
            missing_headers.append(('Referrer-Policy', 'Controls how much referrer info is included with requests', 'CWE-200'))

        if missing_headers:
            for name, desc, cwe in missing_headers:
                findings.append({
                    "title": f"Missing Security Header: {name}",
                    "vulnerability_type": "Missing Security Headers",
                    "severity": "LOW" if name != 'Content-Security-Policy (CSP)' else "MEDIUM",
                    "confidence": "HIGH",
                    "confidence_score": 95,
                    "description": f"The response does not contain the '{name}' header. {desc}.",
                    "evidence": f"Response headers inspected on {target_url}",
                    "remediation": f"Configure web server or application framework to set the '{name}' response header.",
                    "cwe_id": cwe,
                    "url": target_url,
                    "param": name
                })
        return findings

    @staticmethod
    def check_clickjacking(response, target_url):
        findings = []
        headers = response.headers
        x_frame_options = headers.get('X-Frame-Options', '').upper()
        csp = headers.get('Content-Security-Policy', '').lower()
        is_vulnerable = True
        if x_frame_options in ['DENY', 'SAMEORIGIN']:
            is_vulnerable = False
        elif 'frame-ancestors' in csp:
            is_vulnerable = False

        if is_vulnerable:
            findings.append({
                "title": "Clickjacking Vulnerability (Missing Frame Protection)",
                "vulnerability_type": "Clickjacking",
                "severity": "MEDIUM",
                "confidence": "HIGH",
                "confidence_score": 95,
                "description": "The web application does not set X-Frame-Options or Content-Security-Policy frame-ancestors headers. Attackers can embed this page inside an <iframe> on a malicious website to trick users into executing unintentional actions.",
                "evidence": f"X-Frame-Options: '{x_frame_options or 'Not Set'}' | CSP frame-ancestors: '{'frame-ancestors' in csp}'",
                "remediation": "Set 'X-Frame-Options: SAMEORIGIN' or use 'Content-Security-Policy: frame-ancestors \'self\'' header.",
                "cwe_id": "CWE-1021",
                "url": target_url,
                "param": "X-Frame-Options"
            })
        return findings

    @staticmethod
    def check_cors(rate_limiter, target_url):
        findings = []
        custom_origin = "https://evil-attacker-site.com"
        try:
            res = rate_limiter.get(target_url, headers={"Origin": custom_origin})
            if res and hasattr(res, 'headers'):
                aco = res.headers.get('Access-Control-Allow-Origin', '')
                acac = res.headers.get('Access-Control-Allow-Credentials', '').lower()

                if aco == '*' and acac == 'true':
                    findings.append({
                        "title": "Critical CORS Misconfiguration (Wildcard Origin with Credentials)",
                        "vulnerability_type": "CORS Misconfiguration",
                        "severity": "CRITICAL",
                        "confidence": "HIGH",
                        "confidence_score": 95,
                        "description": "The server sets Access-Control-Allow-Origin to '*' while allowing credentials (cookies/auth headers). External malicious sites can read authenticated response data.",
                        "evidence": f"Access-Control-Allow-Origin: {aco}\nAccess-Control-Allow-Credentials: {acac}",
                        "remediation": "Do not combine wildcard origins with credentials. Explicitly whitelist trusted origin domains.",
                        "cwe_id": "CWE-942",
                        "url": target_url,
                        "param": "Origin"
                    })
                elif aco == custom_origin:
                    findings.append({
                        "title": "CORS Misconfiguration (Arbitrary Origin Reflection)",
                        "vulnerability_type": "CORS Misconfiguration",
                        "severity": "HIGH",
                        "confidence": "HIGH",
                        "confidence_score": 90,
                        "description": "The server dynamically reflects any untrusted incoming Origin header into Access-Control-Allow-Origin.",
                        "evidence": f"Sent Origin: {custom_origin}\nReturned Access-Control-Allow-Origin: {aco}",
                        "remediation": "Validate incoming Origin header against a strict server-side whitelist before echoing it back.",
                        "cwe_id": "CWE-942",
                        "url": target_url,
                        "param": "Origin"
                    })
        except Exception as e:
            logger.debug(f"CORS check error: {e}")
        return findings

    @staticmethod
    def check_cookie_flags(response, target_url):
        findings = []
        if not response or 'Set-Cookie' not in response.headers:
            return findings
        raw_cookies = response.headers.get('Set-Cookie', '')
        for cookie_str in raw_cookies.split(','):
            c_lower = cookie_str.lower()
            if not c_lower.strip():
                continue
            cookie_name = cookie_str.split('=')[0].strip()
            missing_flags = []
            if 'httponly' not in c_lower:
                missing_flags.append('HttpOnly')
            if 'secure' not in c_lower and urlparse(target_url).scheme == 'https':
                missing_flags.append('Secure')
            if 'samesite' not in c_lower:
                missing_flags.append('SameSite')

            if missing_flags:
                findings.append({
                    "title": f"Insecure Cookie Flags ({cookie_name})",
                    "vulnerability_type": "Cookie Security",
                    "severity": "MEDIUM" if 'HttpOnly' in missing_flags else "LOW",
                    "confidence": "HIGH",
                    "confidence_score": 90,
                    "description": f"The cookie '{cookie_name}' is missing security flags: {', '.join(missing_flags)}. Missing HttpOnly allows client-side script access (XSS token theft). Missing Secure transmits cookies over plaintext HTTP.",
                    "evidence": f"Set-Cookie header snippet: {cookie_str.strip()[:150]}",
                    "remediation": "Append 'HttpOnly; Secure; SameSite=Lax' flags to all session and sensitive cookies.",
                    "cwe_id": "CWE-614",
                    "url": target_url,
                    "param": cookie_name
                })
        return findings

    @staticmethod
    def check_directory_listing(rate_limiter, target_url):
        findings = []
        test_paths = ["/images/", "/assets/", "/uploads/", "/static/", "/css/"]
        for path in test_paths:
            test_url = urljoin(target_url, path)
            try:
                res = rate_limiter.get(test_url)
                if res and res.status_code == 200:
                    body = res.text.lower()
                    if "index of /" in body or "directory listing for" in body or "<title>index of" in body:
                        findings.append({
                            "title": f"Directory Listing Enabled ({path})",
                            "vulnerability_type": "Directory Indexing",
                            "severity": "MEDIUM",
                            "confidence": "HIGH",
                            "confidence_score": 95,
                            "description": f"Directory indexing is enabled on '{path}'. Anyone can view and download all files inside this directory.",
                            "evidence": f"URL: {test_url}\nHTML Title contains 'Index of'",
                            "remediation": "Disable directory listing in web server configuration (Options -Indexes in Apache, autoindex off in Nginx).",
                            "cwe_id": "CWE-548",
                            "url": test_url,
                            "param": path
                        })
                        break
            except Exception as e:
                logger.debug(f"Directory listing check error on {test_url}: {e}")
        return findings

    @staticmethod
    def check_reflected_xss(rate_limiter, target_url):
        findings = []
        payload = "<script>alert('VULN_XSS_998')</script>"
        test_param_url = f"{target_url}{'&' if '?' in target_url else '?'}q={payload}&search={payload}"
        try:
            res = rate_limiter.get(test_param_url)
            if res and payload in res.text:
                confidence_data = ConfidenceAnalyzer.calculate_confidence("XSS", {
                    'payload': payload,
                    'response_body': res.text,
                    'response_status': res.status_code,
                    'reflected': True,
                    'context': 'html_body'
                })
                findings.append({
                    "title": "Reflected Cross-Site Scripting (XSS)",
                    "vulnerability_type": "XSS",
                    "severity": "HIGH",
                    "confidence": confidence_data['confidence'],
                    "confidence_score": confidence_data['confidence_score'],
                    "description": "User input passed in query parameters is echoed back directly into the HTML response without adequate sanitization or HTML entity encoding.",
                    "evidence": f"Tested URL: {test_param_url}\nPayload successfully reflected unescaped in response.",
                    "remediation": "Contextually encode user input before outputting it into HTML template using HTML entity encoding.",
                    "cwe_id": "CWE-79",
                    "url": target_url,
                    "param": "q / search"
                })
        except Exception as e:
            logger.debug(f"XSS check error: {e}")
        return findings

    @staticmethod
    def check_sql_injection(rate_limiter, target_url):
        findings = []
        sqli_payloads = ["'", "1' OR '1'='1", "1' AND 1=1--"]
        sql_errors = [
            "you have an error in your sql syntax",
            "unclosed quotation mark after the character string",
            "quoted string not properly terminated",
            "sqlite3.operationalerror",
            "pg::error",
            "ORA-00933"
        ]
        for payload in sqli_payloads:
            test_url = f"{target_url}{'&' if '?' in target_url else '?'}id={payload}"
            try:
                res = rate_limiter.get(test_url)
                if res:
                    body_lower = res.text.lower()
                    matched_error = next((err for err in sql_errors if err in body_lower), None)
                    if matched_error:
                        confidence_data = ConfidenceAnalyzer.calculate_confidence("SQLi", {
                            'payload': payload,
                            'response_body': res.text,
                            'response_status': res.status_code,
                            'error_matched': matched_error
                        })
                        findings.append({
                            "title": "SQL Injection (SQLi) Error-Based",
                            "vulnerability_type": "SQLi",
                            "severity": "CRITICAL",
                            "confidence": confidence_data['confidence'],
                            "confidence_score": confidence_data['confidence_score'],
                            "description": f"The application returns a raw database driver error when single quotes or SQL syntax characters are injected ('{matched_error}'). This indicates unescaped SQL queries.",
                            "evidence": f"Tested URL: {test_url}\nMatched SQL Error: {matched_error}",
                            "remediation": "Use parameterized queries (prepared statements) or Object-Relational Mapping (ORM) tools. Never concatenate user input directly into SQL strings.",
                            "cwe_id": "CWE-89",
                            "url": test_url,
                            "param": "id"
                        })
                        break
            except Exception as e:
                logger.debug(f"SQLi check error: {e}")
        return findings

    @staticmethod
    def check_open_redirect(rate_limiter, target_url):
        findings = []
        redirect_target = "https://example.com"
        test_url = f"{target_url}{'&' if '?' in target_url else '?'}redirect={redirect_target}&next={redirect_target}&url={redirect_target}"
        try:
            res = rate_limiter.get(test_url, allow_redirects=False)
            if res and res.status_code in [301, 302, 303, 307, 308]:
                location = res.headers.get('Location', '')
                if redirect_target in location or "example.com" in location:
                    findings.append({
                        "title": "Open Redirect Vulnerability",
                        "vulnerability_type": "Open Redirect",
                        "severity": "MEDIUM",
                        "confidence": "HIGH",
                        "confidence_score": 90,
                        "description": "The application redirects users to arbitrary external URLs specified via request parameters without proper validation.",
                        "evidence": f"Status Code: {res.status_code}\nLocation Header: {location}",
                        "remediation": "Restrict redirection destinations to relative local paths or validate target URLs against an explicit domain whitelist.",
                        "cwe_id": "CWE-601",
                        "url": test_url,
                        "param": "redirect / next / url"
                    })
        except Exception as e:
            logger.debug(f"Open redirect check error: {e}")
        return findings

    @staticmethod
    def check_exposed_admin_portals(rate_limiter, target_url):
        findings = []
        admin_paths = ["/admin", "/admin/login", "/dashboard", "/cpanel", "/user/login"]
        for path in admin_paths:
            admin_url = urljoin(target_url, path)
            try:
                res = rate_limiter.get(admin_url)
                if res and res.status_code == 200:
                    body = res.text.lower()
                    if any(term in body for term in ["login", "password", "username", "sign in", "dashboard"]):
                        findings.append({
                            "title": f"Exposed Administrative Portal ({path})",
                            "vulnerability_type": "Exposed Admin Panel",
                            "severity": "LOW",
                            "confidence": "HIGH",
                            "confidence_score": 85,
                            "description": f"Administrative login portal is publicly reachable at '{path}'. This increases attack surface for brute-force and credential stuffing attacks.",
                            "evidence": f"URL: {admin_url}\nStatus: 200 OK",
                            "remediation": "Restrict admin portal access using IP whitelisting, VPN requirement, or multi-factor authentication (MFA).",
                            "cwe_id": "CWE-200",
                            "url": admin_url,
                            "param": path
                        })
                        break
            except Exception as e:
                logger.debug(f"Admin portal check error: {e}")
        return findings
