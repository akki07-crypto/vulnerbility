import re
from bs4 import BeautifulSoup

async def check_csrf(session, url):
    """Detect forms missing CSRF tokens."""
    findings = []
    try:
        # Fetch the page
        async with session.get(url, timeout=8) as resp:
            html = await resp.text()
            soup = BeautifulSoup(html, 'html.parser')
            
            # Find all forms
            forms = soup.find_all('form')
            for form in forms:
                # Check if form has any input with CSRF-like name
                csrf_patterns = ['csrf', 'token', '_token', 'csrf_token', 'csrfmiddlewaretoken']
                inputs = form.find_all('input')
                has_csrf = False
                for inp in inputs:
                    name = inp.get('name', '').lower()
                    if any(pattern in name for pattern in csrf_patterns):
                        has_csrf = True
                        break
                
                # Also check for hidden input with CSRF value
                if not has_csrf:
                    for inp in inputs:
                        if inp.get('type') == 'hidden' and len(inp.get('value', '')) > 20:
                            has_csrf = True
                            break
                
                if not has_csrf:
                    action = form.get('action', url)
                    method = form.get('method', 'GET').upper()
                    findings.append({
                        'finding_name': 'Missing CSRF Token',
                        'severity': 'High',
                        'description': f"Form to '{action}' (method: {method}) lacks CSRF protection.",
                        'recommendation': 'Add CSRF tokens to all POST/PUT/DELETE forms. Use framework features (Django CSRF, Flask-WTF, etc.)',
                        'confidence': 90,
                        'fix_detail': {
                            'risk': 'Attackers can perform unauthorized actions on behalf of authenticated users.',
                            'steps': [
                                'Identify your web framework (Django, Flask, Spring, etc.)',
                                'Enable built-in CSRF protection for all state-changing requests.',
                                'For Django: Ensure {% csrf_token %} is in all forms.',
                                'For Flask: Install Flask-WTF and use `form.hidden_tag()`.',
                                'For Spring: Enable CSRF protection in SecurityConfig.',
                                'Test by submitting forms without token – they should be rejected.'
                            ]
                        }
                    })
    except Exception as e:
        # Silently skip if HTML can't be parsed
        pass
    return findings
