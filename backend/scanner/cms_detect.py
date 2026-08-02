import re
import logging
from bs4 import BeautifulSoup

logger = logging.getLogger(__name__)

async def detect_cms(session, url):
    """
    Asynchronously detects CMS platforms (WordPress, Joomla, etc.) and evaluates version security.
    """
    findings = []
    cms_name = None
    version = None
    try:
        # WordPress Detection
        async with session.get(url.rstrip('/') + '/wp-admin', timeout=5) as r:
            if r.status in [200, 403]:
                cms_name = 'WordPress'

        if cms_name == 'WordPress':
            async with session.get(url, timeout=5) as r:
                html = await r.text()
                v = re.search(r'<meta name="generator" content="WordPress ([0-9.]+)"', html)
                if v:
                    version = v.group(1)
            
            if not version:
                async with session.get(url.rstrip('/') + '/readme.html', timeout=3) as r:
                    if r.status == 200:
                        text = await r.text()
                        v = re.search(r'Version ([0-9.]+)', text)
                        if v:
                            version = v.group(1)
            
            if version and version < '5.8.0':
                findings.append({
                    'finding_name': 'WordPress Outdated',
                    'severity': 'Critical',
                    'description': f"WordPress version {version} detected, which is outdated and has known CVE vulnerabilities.",
                    'recommendation': "Update WordPress to the latest stable security release."
                })
            else:
                findings.append({
                    'finding_name': 'WordPress Detected',
                    'severity': 'Low',
                    'description': f"WordPress CMS detected. Version: {version if version else 'Unknown'}",
                    'recommendation': "Keep WordPress core, themes, and plugins continuously updated."
                })
        else:
            # Joomla Detection
            async with session.get(url.rstrip('/') + '/administrator', timeout=5) as r:
                if r.status in [200, 403]:
                    findings.append({
                        'finding_name': 'Joomla Detected',
                        'severity': 'Low',
                        'description': "Joomla CMS detected via administrator portal.",
                        'recommendation': "Keep Joomla core and components updated."
                    })
    except Exception as e:
        logger.debug(f"Async CMS detection error on {url}: {e}")

    return findings

class CMSDetector:
    """
    Fingerprints CMS platforms (WordPress, Joomla, Drupal, Magento, Shopify, etc.)
    and extracts metadata / version information synchronously.
    """

    @classmethod
    def detect(cls, response, rate_limiter=None, base_url=None):
        if response is None:
            return {"name": "Unknown", "version": None, "details": "No response"}

        body = response.text if hasattr(response, 'text') else ''
        headers = response.headers
        soup = BeautifulSoup(body, 'html.parser')

        cms_info = {
            "name": "Unknown",
            "version": None,
            "details": []
        }

        # 1. Meta Generator Tag Check
        meta_generator = soup.find('meta', attrs={'name': re.compile(r'generator', re.I)})
        if meta_generator and meta_generator.get('content'):
            content = meta_generator['content'].strip()
            if 'wordpress' in content.lower():
                cms_info["name"] = "WordPress"
                version_match = re.search(r'wordpress\s*([\d\.]+)', content, re.I)
                if version_match:
                    cms_info["version"] = version_match.group(1)
            elif 'joomla' in content.lower():
                cms_info["name"] = "Joomla"
                version_match = re.search(r'joomla!\s*([\d\.]+)', content, re.I)
                if version_match:
                    cms_info["version"] = version_match.group(1)
            elif 'drupal' in content.lower():
                cms_info["name"] = "Drupal"
                version_match = re.search(r'drupal\s*([\d\.]+)', content, re.I)
                if version_match:
                    cms_info["version"] = version_match.group(1)
            elif 'ghost' in content.lower():
                cms_info["name"] = "Ghost"
            elif 'wix' in content.lower():
                cms_info["name"] = "Wix"
            elif 'shopify' in content.lower():
                cms_info["name"] = "Shopify"

        # 2. Path & HTML Signatures check if Meta Generator was inconclusive
        if cms_info["name"] == "Unknown":
            if '/wp-content/' in body or '/wp-includes/' in body or 'wp-json' in body:
                cms_info["name"] = "WordPress"
                cms_info["details"].append("Found wp-content / wp-includes path references")
            elif '/media/system/' in body or 'option=com_' in body or '/components/com_' in body:
                cms_info["name"] = "Joomla"
                cms_info["details"].append("Found Joomla component path references")
            elif 'drupal.js' in body or 'sites/all/themes' in body or 'sites/default/files' in body:
                cms_info["name"] = "Drupal"
                cms_info["details"].append("Found Drupal JS and directory references")
            elif 'mage/cookies.js' in body or '/skin/frontend/' in body or 'static/frontend/' in body:
                cms_info["name"] = "Magento"
                cms_info["details"].append("Found Magento theme references")
            elif 'cdn.shopify.com' in body or 'Shopify.theme' in body:
                cms_info["name"] = "Shopify"
                cms_info["details"].append("Found Shopify CDN and JS objects")
            elif 'static.wixstatic.com' in body:
                cms_info["name"] = "Wix"
                cms_info["details"].append("Found Wix static assets")
            elif 'sqsp-cdn' in body or 'Squarespace.onInitialize' in body:
                cms_info["name"] = "Squarespace"
                cms_info["details"].append("Found Squarespace CDN")

        # 3. Header check (e.g. X-Generator: Drupal)
        if 'x-generator' in headers:
            gen_hdr = headers['x-generator']
            if 'drupal' in gen_hdr.lower():
                cms_info["name"] = "Drupal"
            elif 'wordpress' in gen_hdr.lower():
                cms_info["name"] = "WordPress"

        if cms_info["name"] != "Unknown":
            display = cms_info["name"]
            if cms_info["version"]:
                display += f" v{cms_info['version']}"
            return display
        
        return "None (Custom or Unrecognized CMS)"
