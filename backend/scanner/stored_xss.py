import re
from urllib.parse import urljoin, urlparse
from bs4 import BeautifulSoup

async def check_stored_xss(session, url):
    """Basic crawler to detect stored/reflected XSS vulnerabilities in forms."""
    findings = []
    
    try:
        # Get the page HTML
        async with session.get(url, timeout=8) as resp:
            html = await resp.text()
            soup = BeautifulSoup(html, 'html.parser')
            
            # Find all forms
            forms = soup.find_all('form')
            if not forms:
                return findings
            
            # Test first 3 forms (to save time)
            for form in forms[:3]:
                # Get form action URL
                action = form.get('action', '')
                if action:
                    # Resolve relative URLs
                    action_url = urljoin(url, action)
                else:
                    action_url = url  # Submit to same page
                
                # Get method (default: GET)
                method = form.get('method', 'GET').upper()
                
                # Extract all input fields
                inputs = form.find_all('input')
                if not inputs:
                    continue
                
                # Build form data with XSS payload
                form_data = {}
                xss_payload = '<script>alert("XSS")</script>'
                
                for inp in inputs:
                    name = inp.get('name')
                    if name and inp.get('type') in [None, 'text', 'hidden', 'search', 'email', 'url']:
                        # Don't override CSRF tokens or other hidden fields
                        if 'csrf' in name.lower() or 'token' in name.lower():
                            continue
                        form_data[name] = xss_payload
                
                if not form_data:
                    continue
                
                # Submit the form
                try:
                    if method == 'POST':
                        async with session.post(action_url, data=form_data, timeout=8) as resp2:
                            response_text = await resp2.text()
                    else:
                        # GET method: append data to URL
                        from urllib.parse import urlencode
                        query_string = urlencode(form_data)
                        sep = '&' if '?' in action_url else '?'
                        test_url = f"{action_url}{sep}{query_string}"
                        async with session.get(test_url, timeout=8) as resp2:
                            response_text = await resp2.text()
                    
                    # Check if XSS payload appears unencoded in response
                    # Safe check: look for raw script tag (not encoded)
                    if '<script>alert("XSS")</script>' in response_text:
                        # Verify it's not HTML-encoded (which would be safe)
                        if '&lt;script&gt;' not in response_text:
                            findings.append({
                                'finding_name': 'Stored/Reflected XSS',
                                'severity': 'Critical',
                                'description': f"XSS payload reflected from {action_url} (method: {method})",
                                'recommendation': 'Sanitize ALL user inputs. Use HTML encoding. Implement CSP.',
                                'confidence': 90,
                                'fix_detail': {
                                    'risk': 'Attackers can steal cookies, session tokens, and perform actions on behalf of users.',
                                    'steps': [
                                        'Use HTML encoding/escaping for all user-generated content.',
                                        'Implement Content-Security-Policy (CSP) header.',
                                        'Use framework security features (Django auto-escaping, etc.).',
                                        'Validate and sanitize all inputs on the server side.',
                                        'Consider using a sanitization library (e.g., DOMPurify).'
                                    ]
                                }
                            })
                except:
                    # Skip silently if form submission fails
                    pass
                    
    except Exception as e:
        # Don't let one check break the whole scan
        pass
    
    return findings
