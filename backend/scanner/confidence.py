def calculate_confidence(finding, evidence_dict=None):
    """Calculate confidence score for a finding."""
    if isinstance(finding, str):
        return ConfidenceAnalyzer.calculate_confidence(finding, evidence_dict or {})

    name = finding.get('finding_name', finding.get('title', ''))
    description = finding.get('description', '')
    confidence = 70  # default
    severity = finding.get('severity', 'Low')

    # ---------- HEADERS (almost always accurate) ----------
    if 'Missing' in name or 'Header' in name:
        confidence = 99
        severity = severity  # keep original (e.g., High for CSP)

    # ---------- SSL/TLS ----------
    elif 'SSL' in name or 'TLS' in name:
        if 'Expired' in name:
            confidence = 98
        elif 'Weak' in name:
            confidence = 95
        else:
            confidence = 85

    # ---------- COOKIES ----------
    elif 'Cookie' in name:
        confidence = 95

    # ---------- SENSITIVE FILES ----------
    elif 'Sensitive' in name or 'File' in name:
        if 'Status: 200' in description:
            confidence = 95
            severity = 'Critical'
        elif 'Status: 403' in description:
            confidence = 60
            severity = 'Medium'   # blocked, not critical
        else:
            confidence = 40
            severity = 'Low'

    # ---------- DIRECTORY LISTING ----------
    elif 'Directory' in name:
        if 'Index of' in description:
            confidence = 98
        else:
            confidence = 70

    # ---------- XSS ----------
    elif 'XSS' in name:
        if '<script>' in description:
            confidence = 98
        else:
            confidence = 50

    # ---------- SQLi ----------
    elif 'SQL' in name and 'Injection' in name:
        if 'SQL syntax' in description or 'MySQL' in description:
            confidence = 95
        else:
            confidence = 45

    # ---------- CORS ----------
    elif 'CORS' in name:
        if 'untrusted' in description or '*' in description:
            confidence = 95
        else:
            confidence = 70

    # ---------- CSRF ----------
    elif 'CSRF' in name:
        confidence = 90

    # ---------- CMS ----------
    elif 'WordPress' in name or 'Joomla' in name:
        confidence = 85 if 'Version:' in description else 65

    # ---------- WAF ----------
    elif 'WAF' in name:
        confidence = 85

    # ---------- MIXED CONTENT ----------
    elif 'Mixed' in name:
        confidence = 90

    # ---------- ROBOTS ----------
    elif 'Robots' in name:
        confidence = 80

    # ---------- LEAKAGE ----------
    elif 'Leakage' in name or 'Trace' in name:
        confidence = 85

    # ---------- DEFAULT ----------
    else:
        confidence = 70

    # Adjust severity based on confidence (if not already set)
    if confidence < 40:
        severity = 'Low'
    elif confidence < 60 and severity in ['Critical', 'High']:
        severity = 'Medium'
    elif confidence < 80 and severity == 'Critical':
        severity = 'High'

    finding['confidence'] = confidence
    finding['severity'] = severity
    return finding

class ConfidenceAnalyzer:
    """
    False Positive Filtering and Confidence Scoring Engine.
    Evaluates raw vulnerability indicators and assigns a confidence score (0-100)
    and confidence label (HIGH, MEDIUM, LOW).
    """

    @staticmethod
    def calculate_confidence(vulnerability_type, evidence_dict):
        """
        Calculates confidence score based on evidence quality.
        """
        score = 50 # Default baseline confidence
        
        # Soft 404 penalty
        if evidence_dict.get('soft_404', False):
            return {'confidence': 'LOW', 'confidence_score': 15, 'reason': 'Target uses Soft 404 pages (200 OK on invalid routes)'}

        reflected = evidence_dict.get('reflected', False)
        payload = evidence_dict.get('payload', '')
        response_body = evidence_dict.get('response_body', '')
        context = evidence_dict.get('context', '')
        error_matched = evidence_dict.get('error_matched', '')
        status = evidence_dict.get('response_status', 0)

        # Vulnerability-specific confidence logic
        if vulnerability_type in ['XSS', 'Cross-Site Scripting']:
            if reflected and payload in response_body:
                if context == 'javascript':
                    score = 95
                elif context == 'html_body':
                    score = 90
                elif context == 'attribute':
                    score = 80
                else:
                    score = 70
            elif reflected:
                score = 60
            else:
                score = 30

        elif vulnerability_type in ['SQLi', 'SQL Injection']:
            if error_matched:
                score = 95 # Database error string clearly matched
            elif status == 500 and not evidence_dict.get('baseline_500', False):
                score = 70
            elif reflected:
                score = 50
            else:
                score = 25

        elif vulnerability_type in ['Information Leakage', 'Exposed Sensitive File']:
            if status == 200:
                if evidence_dict.get('valid_file_signature', False):
                    score = 95
                elif len(response_body) > 50:
                    score = 80
                else:
                    score = 45
            else:
                score = 20

        elif vulnerability_type in ['Missing Security Headers', 'Clickjacking', 'CORS Misconfiguration']:
            score = 95 if evidence_dict.get('header_missing', False) or evidence_dict.get('cors_wildcard', False) else 70

        elif vulnerability_type in ['Open Redirect']:
            if status in [301, 302, 303, 307, 308] and evidence_dict.get('location_header_matches', False):
                score = 90
            else:
                score = 35

        else:
            if reflected:
                score += 20
            if status == 200:
                score += 15

        # Normalize score bounds
        score = max(5, min(100, score))

        if score >= 85:
            confidence = 'HIGH'
        elif score >= 55:
            confidence = 'MEDIUM'
        else:
            confidence = 'LOW'

        return {
            'confidence': confidence,
            'confidence_score': score
        }

    @staticmethod
    def is_false_positive(finding_dict):
        """Returns True if finding is likely a false positive that should be filtered."""
        score = finding_dict.get('confidence_score', 50)
        confidence = finding_dict.get('confidence', 'MEDIUM')
        
        if score < 25 or confidence == 15 or confidence == 'LOW' and not finding_dict.get('evidence'):
            return True
            
        return False

import json
import os

def load_detailed_fix(finding_name):
    """Load detailed fix recommendation from JSON."""
    path = os.path.join(os.path.dirname(__file__), '..', 'fix_recommendations.json')
    try:
        with open(path, 'r', encoding='utf-8') as f:
            data = json.load(f)
        return data.get(finding_name, {})
    except:
        return {}

