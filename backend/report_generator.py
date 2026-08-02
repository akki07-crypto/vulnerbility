import os
import datetime
from io import BytesIO
from jinja2 import Template
from reportlab.lib.pagesizes import letter
from reportlab.lib import colors
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle

def generate_pdf_report(scan_id, target_url, timestamp, findings, summary):
    """
    Generates a PDF security audit report using ReportLab.
    Returns bytes buffer of the PDF file.
    """
    buffer = BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=letter,
        rightMargin=36,
        leftMargin=36,
        topMargin=36,
        bottomMargin=36
    )

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        'DocTitle',
        parent=styles['Heading1'],
        fontSize=22,
        leading=26,
        textColor=colors.HexColor('#1e293b')
    )
    h2_style = ParagraphStyle(
        'DocH2',
        parent=styles['Heading2'],
        fontSize=14,
        leading=18,
        textColor=colors.HexColor('#0f172a'),
        spaceBefore=12,
        spaceAfter=6
    )
    body_style = ParagraphStyle(
        'DocBody',
        parent=styles['Normal'],
        fontSize=10,
        leading=14,
        textColor=colors.HexColor('#334155')
    )
    bold_body = ParagraphStyle(
        'DocBoldBody',
        parent=body_style,
        fontName='Helvetica-Bold'
    )
    fix_style = ParagraphStyle(
        'DocFix',
        parent=body_style,
        textColor=colors.HexColor('#0f766e')
    )

    story = []

    # Title & Metadata
    story.append(Paragraph(f"<b>VulnShield Pro — Security Audit Report</b>", title_style))
    story.append(Spacer(1, 10))
    meta_text = f"<b>Target URL:</b> {target_url}<br/><b>Scan ID:</b> #{scan_id}<br/><b>Generated At:</b> {timestamp}"
    story.append(Paragraph(meta_text, body_style))
    story.append(Spacer(1, 15))

    # Summary Table
    summary_data = [
        ["Critical", "High", "Medium", "Low"],
        [
            str(summary.get('Critical', 0)),
            str(summary.get('High', 0)),
            str(summary.get('Medium', 0)),
            str(summary.get('Low', 0))
        ]
    ]
    summary_table = Table(summary_data, colWidths=[120, 120, 120, 120])
    summary_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#f1f5f9')),
        ('TEXTCOLOR', (0, 0), (0, 0), colors.HexColor('#ef4444')),
        ('TEXTCOLOR', (1, 0), (1, 0), colors.HexColor('#f97316')),
        ('TEXTCOLOR', (2, 0), (2, 0), colors.HexColor('#eab308')),
        ('TEXTCOLOR', (3, 0), (3, 0), colors.HexColor('#3b82f6')),
        ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
        ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
        ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#cbd5e1')),
        ('PADDING', (0, 0), (-1, -1), 8),
    ]))
    story.append(summary_table)
    story.append(Spacer(1, 20))

    # Detailed Findings
    story.append(Paragraph("<b>Detailed Vulnerability Findings</b>", h2_style))
    story.append(Spacer(1, 8))

    if not findings:
        story.append(Paragraph("No vulnerabilities detected in this scan.", body_style))
    else:
        for idx, item in enumerate(findings, 1):
            name = item.get('finding_name') or item.get('title') or 'Vulnerability Finding'
            severity = item.get('severity', 'Low')
            conf = item.get('confidence') or item.get('confidence_score') or 70
            desc = item.get('description', '')
            rec = item.get('recommendation') or item.get('remediation') or 'Manually review security settings.'

            header_text = f"<b>{idx}. {name}</b> [{severity.upper()}] (Confidence: {conf}%)"
            story.append(Paragraph(header_text, bold_body))
            story.append(Spacer(1, 4))
            story.append(Paragraph(f"<b>Description:</b> {desc}", body_style))
            story.append(Spacer(1, 4))
            story.append(Paragraph(f"<b>Fix Recommendation:</b> {rec}", fix_style))
            story.append(Spacer(1, 12))

    doc.build(story)
    pdf_bytes = buffer.getvalue()
    buffer.close()
    return pdf_bytes

def generate_html_report(scan_id, target_url, timestamp, findings, summary):
    """
    Standalone function to generate a styled HTML report string.
    Groups findings by severity: Critical, High, Medium, Low, Informational.
    """
    groups = {'Critical': [], 'High': [], 'Medium': [], 'Low': [], 'Informational': []}
    for f in findings:
        sev = f.get('severity', 'Low')
        if isinstance(sev, str):
            sev = sev.capitalize()
        if sev not in groups:
            sev = 'Low'
        groups[sev].append(f)
    
    html = f"""<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <title>Scan Report - {target_url}</title>
    <style>
        body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; margin:40px; background:#f4f6f9; color:#2c3e50; }}
        .container {{ max-width:1000px; margin:auto; background:white; padding:30px; border-radius:10px; box-shadow:0 4px 12px rgba(0,0,0,0.08); }}
        .header {{ border-bottom: 2px solid #ecf0f1; padding-bottom: 15px; margin-bottom: 20px; }}
        .sev-Critical {{ background:#e74c3c; color:white; padding:5px 15px; border-radius:20px; font-weight:bold; }}
        .sev-High {{ background:#e67e22; color:white; padding:5px 15px; border-radius:20px; font-weight:bold; }}
        .sev-Medium {{ background:#f1c40f; color:#2c3e50; padding:5px 15px; border-radius:20px; font-weight:bold; }}
        .sev-Low {{ background:#3498db; color:white; padding:5px 15px; border-radius:20px; font-weight:bold; }}
        .finding {{ border:1px solid #ecf0f1; padding:18px; margin:14px 0; border-radius:8px; background:#fafbfc; }}
        .fix {{ background:#e8f8f5; padding:12px; border-left:4px solid #1abc9c; margin-top:12px; border-radius:0 6px 6px 0; font-size:14px; }}
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>🛡️ Vulnerability Report</h1>
            <p><strong>Target:</strong> {target_url}<br><strong>Scan ID:</strong> {scan_id}<br><strong>Generated:</strong> {timestamp}</p>
        </div>
        <div style="display:flex; gap:15px; margin:20px 0; flex-wrap:wrap;">
            <span class="sev-Critical">Critical: {summary.get('Critical', 0)}</span>
            <span class="sev-High">High: {summary.get('High', 0)}</span>
            <span class="sev-Medium">Medium: {summary.get('Medium', 0)}</span>
            <span class="sev-Low">Low: {summary.get('Low', 0)}</span>
        </div>
    """
    
    for sev, items in groups.items():
        if not items:
            continue
        html += f"<h2 style='margin-top:25px;'>{sev} ({len(items)})</h2>"
        for item in items:
            name = item.get('finding_name') or item.get('title') or 'Vulnerability Finding'
            conf = item.get('confidence') or item.get('confidence_score') or 70
            desc = item.get('description', '')
            rec = item.get('recommendation') or item.get('remediation') or 'Manually review.'
            
            html += f"""
            <div class="finding">
                <b>{name}</b> 
                <span style="color:gray; font-size:13px;">(Confidence: {conf}%)</span>
                <p style="margin:8px 0; font-size:15px;">{desc}</p>
                <div class="fix"><b>🔧 Fix:</b> {rec}</div>
            </div>
            """
            
    html += "</div></body></html>"
    return html

HTML_REPORT_TEMPLATE = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Vulnerability Audit Report - {{ scan.target_url }}</title>
    <style>
        :root {
            --bg-color: #0f172a;
            --card-bg: #1e293b;
            --text-main: #f8fafc;
            --text-muted: #94a3b8;
            --border-color: #334155;
            --critical: #ef4444;
            --high: #f97316;
            --medium: #eab308;
            --low: #3b82f6;
            --info: #06b6d4;
            --accent: #6366f1;
        }

        body {
            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
            background-color: var(--bg-color);
            color: var(--text-main);
            margin: 0;
            padding: 40px 20px;
            line-height: 1.6;
        }

        .container {
            max-width: 1100px;
            margin: 0 auto;
        }

        .header {
            display: flex;
            justify-content: space-between;
            align-items: center;
            border-bottom: 2px solid var(--border-color);
            padding-bottom: 20px;
            margin-bottom: 30px;
        }

        .header h1 {
            margin: 0;
            font-size: 28px;
            background: linear-gradient(135deg, #a5b4fc, #6366f1);
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
        }

        .header .meta {
            color: var(--text-muted);
            font-size: 14px;
            text-align: right;
        }

        .summary-grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
            gap: 20px;
            margin-bottom: 40px;
        }

        .card {
            background-color: var(--card-bg);
            border: 1px solid var(--border-color);
            border-radius: 12px;
            padding: 20px;
            box-shadow: 0 4px 6px -1px rgba(0, 0, 0, 0.1);
        }

        .card-title {
            font-size: 14px;
            color: var(--text-muted);
            margin-bottom: 8px;
            text-transform: uppercase;
            letter-spacing: 0.05em;
        }

        .card-value {
            font-size: 26px;
            font-weight: 700;
        }

        .risk-score {
            font-size: 36px;
            font-weight: 800;
            color: {% if scan.risk_score >= 7.0 %}var(--critical){% elif scan.risk_score >= 4.0 %}var(--high){% else %}var(--medium){% endif %};
        }

        .badge {
            display: inline-block;
            padding: 4px 10px;
            border-radius: 6px;
            font-size: 12px;
            font-weight: 600;
            text-transform: uppercase;
        }

        .badge-CRITICAL { background: rgba(239, 68, 68, 0.2); color: var(--critical); border: 1px solid var(--critical); }
        .badge-HIGH { background: rgba(249, 115, 22, 0.2); color: var(--high); border: 1px solid var(--high); }
        .badge-MEDIUM { background: rgba(234, 179, 8, 0.2); color: var(--medium); border: 1px solid var(--medium); }
        .badge-LOW { background: rgba(59, 130, 246, 0.2); color: var(--low); border: 1px solid var(--low); }
        .badge-INFO { background: rgba(6, 182, 212, 0.2); color: var(--info); border: 1px solid var(--info); }

        .finding-card {
            background-color: var(--card-bg);
            border: 1px solid var(--border-color);
            border-radius: 12px;
            padding: 24px;
            margin-bottom: 20px;
        }

        .finding-header {
            display: flex;
            justify-content: space-between;
            align-items: center;
            margin-bottom: 12px;
        }

        .finding-title {
            font-size: 20px;
            font-weight: 600;
            margin: 0;
        }

        .finding-meta {
            font-size: 13px;
            color: var(--text-muted);
            margin-bottom: 16px;
        }

        .section-subtitle {
            font-size: 14px;
            font-weight: 700;
            color: var(--accent);
            text-transform: uppercase;
            letter-spacing: 0.05em;
            margin-top: 16px;
            margin-bottom: 6px;
        }

        pre {
            background: #090d16;
            padding: 14px;
            border-radius: 8px;
            overflow-x: auto;
            color: #38bdf8;
            font-family: monospace;
            font-size: 13px;
            border: 1px solid var(--border-color);
        }

        .remediation-box {
            background: rgba(99, 102, 241, 0.1);
            border-left: 4px solid var(--accent);
            padding: 14px;
            border-radius: 0 8px 8px 0;
            margin-top: 12px;
            font-size: 14px;
        }

        footer {
            text-align: center;
            color: var(--text-muted);
            margin-top: 60px;
            font-size: 13px;
            border-top: 1px solid var(--border-color);
            padding-top: 20px;
        }
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <div>
                <h1>Vulnerability Audit Report</h1>
                <div style="color: var(--text-muted); font-size: 15px; margin-top: 4px;">Target: <strong>{{ scan.target_url }}</strong></div>
            </div>
            <div class="meta">
                <div>Scan ID: #{{ scan.id }}</div>
                <div>Generated: {{ generated_at }}</div>
                <div>Scan Type: {{ scan.scan_type | upper }}</div>
            </div>
        </div>

        <div class="summary-grid">
            <div class="card">
                <div class="card-title">Overall Risk Score</div>
                <div class="risk-score">{{ scan.risk_score }} / 10.0</div>
            </div>
            <div class="card">
                <div class="card-title">Total Vulnerabilities</div>
                <div class="card-value">{{ findings | length }}</div>
            </div>
            <div class="card">
                <div class="card-title">WAF Protection</div>
                <div class="card-value" style="font-size: 18px; color: #a7f3d0;">{{ scan.waf_detected or 'None' }}</div>
            </div>
            <div class="card">
                <div class="card-title">CMS Fingerprint</div>
                <div class="card-value" style="font-size: 18px; color: #bae6fd;">{{ scan.cms_detected or 'None' }}</div>
            </div>
        </div>

        <h2 style="border-bottom: 1px solid var(--border-color); padding-bottom: 10px; margin-bottom: 24px;">Detailed Findings</h2>

        {% if findings %}
            {% for f in findings %}
            <div class="finding-card">
                <div class="finding-header">
                    <h3 class="finding-title">{{ f.finding_name or f.title }}</h3>
                    <div>
                        <span class="badge badge-{{ f.severity }}">{{ f.severity }}</span>
                        <span class="badge" style="background: #334155; color: #f1f5f9; margin-left: 6px;">Confidence: {{ f.confidence or f.confidence_score or 70 }}%</span>
                    </div>
                </div>

                <div class="finding-meta">
                    <strong>CWE:</strong> {{ f.cwe_id or 'N/A' }} | 
                    <strong>Category:</strong> {{ f.vulnerability_type or f.finding_name or 'General' }} | 
                    <strong>URL:</strong> {{ f.url or scan.target_url }}
                </div>

                <div class="section-subtitle">Description</div>
                <p style="margin: 0; font-size: 15px;">{{ f.description }}</p>

                {% if f.evidence %}
                <div class="section-subtitle">Evidence & Proof of Concept</div>
                <pre>{{ f.evidence }}</pre>
                {% endif %}

                {% if f.recommendation or f.remediation %}
                <div class="section-subtitle">Remediation Guidance</div>
                <div class="remediation-box">
                    {{ f.recommendation or f.remediation }}
                </div>
                {% endif %}
            </div>
            {% endfor %}
        {% else %}
            <div class="card" style="text-align: center; padding: 40px;">
                <h3 style="color: #4ade80; margin-bottom: 10px;">No Vulnerabilities Detected</h3>
                <p style="color: var(--text-muted); margin: 0;">The target web application passed all security checks cleanly.</p>
            </div>
        {% endif %}

        <footer>
            Generated by Vulnerability Finder Automated Audit Engine • {{ generated_at }}
        </footer>
    </div>
</body>
</html>
"""

class ReportGenerator:
    """
    Generates HTML audit reports and saves them to reports/ directory.
    """

    @classmethod
    def generate_html_report(cls, scan_dict, findings_dicts, output_dir="reports"):
        os.makedirs(output_dir, exist_ok=True)
        filename = f"report_scan_{scan_dict['id']}_{datetime.datetime.now().strftime('%Y%m%d_%H%M%S')}.html"
        file_path = os.path.join(output_dir, filename)

        template = Template(HTML_REPORT_TEMPLATE)
        html_content = template.render(
            scan=scan_dict,
            findings=findings_dicts,
            generated_at=datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S UTC")
        )

        with open(file_path, "w", encoding="utf-8") as f:
            f.write(html_content)

        return file_path
