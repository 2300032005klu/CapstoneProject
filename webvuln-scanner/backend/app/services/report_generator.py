"""
Generates HTML and PDF reports for a completed scan, covering:
executive summary, target info, scan config, statistics, severity
distribution, vulnerability summary, detailed findings + evidence,
remediation recommendations, methodology, and limitations.
"""
from __future__ import annotations

import datetime as dt
import os

from jinja2 import Environment, BaseLoader, select_autoescape
from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.pdfgen.canvas import Canvas
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import (
    Flowable,
    KeepTogether,
    LongTable,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)
from sqlalchemy.orm import Session

from app.config import settings
from app.models.report import Report
from app.models.scan import Scan
from app.models.user import User
from app.models.vulnerability import Vulnerability
from app.services.severity import severity_rank

SEVERITY_COLORS = {
    "Critical": "#B91C1C",
    "High": "#EA580C",
    "Medium": "#CA8A04",
    "Low": "#0F766E",
    "Informational": "#64748B",
}
PDF_REPORT_LAYOUT_VERSION = "cyber19-2026-11-v1"

HTML_TEMPLATE = """
<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8">
<title>Vulnerability Scan Report - {{ scan.name }}</title>
<style>
  body { font-family: 'Segoe UI', Arial, sans-serif; background:#0f172a; color:#e2e8f0; margin:0; padding:40px; }
  h1,h2,h3 { color:#f8fafc; }
  .container { max-width: 960px; margin: 0 auto; }
  .card { background:#1e293b; border-radius:10px; padding:24px; margin-bottom:24px; border:1px solid #334155; }
  table { width:100%; border-collapse: collapse; margin-top: 12px; }
  th, td { text-align:left; padding:8px 10px; border-bottom:1px solid #334155; font-size: 14px;}
  th { color:#94a3b8; text-transform:uppercase; font-size:12px; }
  .badge { display:inline-block; padding:3px 10px; border-radius:12px; font-size:12px; font-weight:600; color:white; }
  .finding { border-left:4px solid #334155; padding:14px 18px; margin-bottom:14px; background:#0f172a; border-radius:6px;}
  .meta { color:#94a3b8; font-size: 13px; margin: 4px 0;}
  .evidence { background:#020617; padding:10px; border-radius:6px; font-family: monospace; font-size:12px; white-space:pre-wrap; margin-top:8px;}
  .footer { color:#64748b; font-size:12px; margin-top: 40px; }
</style>
</head>
<body>
<div class="container">
  <h1>Web Application Vulnerability Scan Report</h1>
  <div class="card">
    <h2>1. Executive Summary</h2>
    <p>This report presents the results of an automated security assessment of
    <strong>{{ scan.target_url }}</strong> performed on {{ scan.started_at }}.
    A total of <strong>{{ vulns|length }}</strong> findings were identified across
    {{ scan.pages_discovered }} pages and {{ scan.forms_discovered }} forms.</p>
  </div>

  <div class="card">
    <h2>2. Target Information</h2>
    <table>
      <tr><th>Scan ID</th><td>{{ scan.id }}</td></tr>
      <tr><th>Target URL</th><td>{{ scan.target_url }}</td></tr>
      <tr><th>Scan Name</th><td>{{ scan.name }}</td></tr>
      <tr><th>Scan Started</th><td>{{ scan.started_at }}</td></tr>
      <tr><th>Scan Finished</th><td>{{ scan.finished_at }}</td></tr>
    </table>
  </div>

  <div class="card">
    <h2>3. Scan Configuration</h2>
    <table>
      <tr><th>Max Crawl Depth</th><td>{{ scan.max_depth }}</td></tr>
      <tr><th>Max Pages</th><td>{{ scan.max_pages }}</td></tr>
      <tr><th>Request Timeout</th><td>{{ scan.request_timeout }}s</td></tr>
      <tr><th>Modules</th><td>{{ scan.modules }}</td></tr>
    </table>
  </div>

  <div class="card">
    <h2>4. Scan Statistics</h2>
    <table>
      <tr><th>Pages Discovered</th><td>{{ scan.pages_discovered }}</td></tr>
      <tr><th>Forms Discovered</th><td>{{ scan.forms_discovered }}</td></tr>
      <tr><th>Requests Sent</th><td>{{ scan.requests_sent }}</td></tr>
      <tr><th>Findings</th><td>{{ vulns|length }}</td></tr>
    </table>
  </div>

  <div class="card">
    <h2>5. Severity Distribution</h2>
    <table>
      <tr><th>Severity</th><th>Count</th></tr>
      {% for sev, count in severity_counts.items() %}
      <tr><td><span class="badge" style="background:{{ colors[sev] }}">{{ sev }}</span></td><td>{{ count }}</td></tr>
      {% endfor %}
    </table>
  </div>

  <div class="card">
    <h2>6. Vulnerability Summary</h2>
    <table>
      <tr><th>Type</th><th>Severity</th><th>URL</th><th>Parameter</th></tr>
      {% for v in vulns %}
      <tr>
        <td>{{ v.type }}</td>
        <td><span class="badge" style="background:{{ colors[v.severity.value] }}">{{ v.severity.value }}</span></td>
        <td>{{ v.url }}</td>
        <td>{{ v.parameter or '-' }}</td>
      </tr>
      {% endfor %}
    </table>
  </div>

  <div class="card">
    <h2>7-8. Detailed Findings &amp; Evidence</h2>
    {% for v in vulns %}
    <div class="finding" style="border-left-color:{{ colors[v.severity.value] }}">
      <h3>{{ v.title }} <span class="badge" style="background:{{ colors[v.severity.value] }}">{{ v.severity.value }}</span></h3>
      <div class="meta">URL: {{ v.url }} &nbsp;|&nbsp; Method: {{ v.method or '-' }} &nbsp;|&nbsp; Parameter: {{ v.parameter or '-' }} &nbsp;|&nbsp; Confidence: {{ v.confidence.value }}</div>
      <p>{{ v.description }}</p>
      <p><strong>Impact:</strong> {{ v.impact }}</p>
      <div class="evidence">{{ v.evidence }}</div>
      <p style="margin-top:8px;"><strong>Remediation:</strong> {{ v.remediation }}</p>
      {% if v.references %}<p class="meta">References: {{ v.references }}</p>{% endif %}
    </div>
    {% endfor %}
  </div>

  <div class="card">
    <h2>9. Remediation Recommendations</h2>
    <p>Prioritize remediation in order of severity: address all Critical and High
    findings first, followed by Medium, then Low/Informational items. Re-scan
    after fixes are deployed to confirm resolution.</p>
  </div>

  <div class="card">
    <h2>10. Methodology</h2>
    <p>This assessment was performed using an automated scanner that crawled the
    authorized target and discovered forms and parameters. Only the selected
    modules listed in Scan Configuration were executed. Checks may include
    reflected HTML injection, reproducible database errors, fixed two-account
    resource comparisons, and passive configuration checks. Requests were bounded
    by the configured scope and budgets; no exploit chains or destructive actions
    were performed.</p>
  </div>

  <div class="card">
    <h2>11. Limitations</h2>
    <p>Automated scanning cannot identify all classes of vulnerabilities
    (e.g. complex business-logic flaws or vulnerabilities behind unsupported
    multi-step workflows). Access-control coverage is limited to configured
    identities and fixed resources. XSS findings do not prove JavaScript execution.
    Findings should be
    manually verified, and this report should be supplemented with manual
    security testing for comprehensive coverage.</p>
  </div>

  <div class="footer">
    Generated by Automated Web Application Vulnerability Scanner (educational use) &middot;
    {{ generated_at }} &middot; For authorized security testing only.
  </div>
</div>
</body>
</html>
"""

_env = Environment(loader=BaseLoader(), autoescape=select_autoescape(["html"]))
_template = _env.from_string(HTML_TEMPLATE)


def _xml_escape(text: str) -> str:
    """Escape text for safe inclusion in ReportLab's mini-XML Paragraph
    markup. Evidence/URLs may legitimately contain '<', '>', '&' (e.g. XSS
    probe markers, SQL payloads), which must not be interpreted as markup."""
    if text is None:
        return ""
    return (
        str(text)
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
    )


def _severity_counts(vulns: list[Vulnerability]) -> dict[str, int]:
    order = ["Critical", "High", "Medium", "Low", "Informational"]
    counts = {k: 0 for k in order}
    for v in vulns:
        counts[v.severity.value] = counts.get(v.severity.value, 0) + 1
    return counts


def _format_report_datetime(value: dt.datetime | None) -> str:
    if value is None:
        return "Not recorded"
    if value.tzinfo is None:
        value = value.replace(tzinfo=dt.timezone.utc)
    return value.astimezone(dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def _finding_category(finding: Vulnerability) -> str:
    module_categories = {
        "xss": "XSS",
        "sqli": "Injection",
        "access": "Access Control",
        "headers": "Security Configuration",
        "cookies": "Security Configuration",
        "ssl": "Transport Security",
        "info": "Information Disclosure",
        "dirs": "Information Disclosure",
    }
    return module_categories.get(finding.scanner_module, finding.type or "Other")


def _pdf_multiline(value: str | None) -> str:
    return "<br/>".join(_xml_escape(line) for line in (value or "").splitlines()) or "—"


class _SeverityChart(Flowable):
    def __init__(self, counts: dict[str, int], severity_colors: dict[str, str], text_color, muted_color, track_color):
        super().__init__()
        self.counts = counts
        self.severity_colors = severity_colors
        self.text_color = text_color
        self.muted_color = muted_color
        self.track_color = track_color
        self.height = 78

    def wrap(self, available_width, available_height):
        self.width = available_width
        return self.width, self.height

    def draw(self):
        label_width = 88
        count_width = 24
        bar_x = label_width
        bar_width = max(40, self.width - label_width - count_width - 12)
        max_count = max(self.counts.values(), default=0) or 1
        self.canv.setFont("Helvetica", 7.5)
        for index, (severity, count) in enumerate(self.counts.items()):
            y = self.height - 13 - index * 14
            self.canv.setFillColor(self.muted_color)
            self.canv.drawString(0, y, severity)
            self.canv.setFillColor(self.track_color)
            self.canv.roundRect(bar_x, y - 1, bar_width, 6, 3, stroke=0, fill=1)
            if count:
                self.canv.setFillColor(colors.HexColor(self.severity_colors[severity]))
                self.canv.roundRect(bar_x, y - 1, max(4, bar_width * count / max_count), 6, 3, stroke=0, fill=1)
            self.canv.setFillColor(self.text_color)
            self.canv.drawRightString(self.width, y, str(count))


def generate_html_report(db: Session, scan: Scan) -> str:
    vulns = (
        db.query(Vulnerability)
        .filter(Vulnerability.scan_id == scan.id)
        .all()
    )
    vulns.sort(key=lambda v: severity_rank(v.severity), reverse=True)

    html = _template.render(
        scan=scan,
        vulns=vulns,
        severity_counts=_severity_counts(vulns),
        colors=SEVERITY_COLORS,
        generated_at=dt.datetime.utcnow().isoformat(timespec="seconds") + "Z",
    )

    filename = f"scan_{scan.id}_report.html"
    os.makedirs(settings.REPORTS_DIR, exist_ok=True)
    path = os.path.join(settings.REPORTS_DIR, filename)
    with open(path, "w", encoding="utf-8") as f:
        f.write(html)

    report = db.query(Report).filter_by(scan_id=scan.id, format="html").first()
    report = report or Report(scan_id=scan.id, format="html", file_path=path)
    report.file_path = path
    db.add(report)
    db.commit()
    return path


def generate_pdf_report(db: Session, scan: Scan, theme: str = "light") -> str:
    if theme not in {"light", "dark"}:
        raise ValueError("Report theme must be 'light' or 'dark'.")

    owner = db.get(User, scan.owner_id)
    if owner is None:
        raise ValueError(f"Cannot generate a report because scan owner {scan.owner_id} was not found.")

    palette = {
        "light": {
            "background": "#F4F7FB",
            "surface": "#FFFFFF",
            "surface_alt": "#F8FAFC",
            "text": "#172033",
            "muted": "#64748B",
            "border": "#E2E8F0",
            "brand": "#0F766E",
            "label_background": "#CCFBF1",
            "hero": "#101827",
            "hero_muted": "#CBD5E1",
            "evidence": "#F1F5F9",
            "remediation": "#F0FDFA",
        },
        "dark": {
            "background": "#0B1220",
            "surface": "#111C2D",
            "surface_alt": "#152237",
            "text": "#E5EDF6",
            "muted": "#9AAAC0",
            "border": "#29384D",
            "brand": "#2DD4BF",
            "label_background": "#123B3B",
            "hero": "#101827",
            "hero_muted": "#A9B8C8",
            "evidence": "#0D1726",
            "remediation": "#123735",
        },
    }[theme]
    severity_colors = SEVERITY_COLORS if theme == "light" else {
        "Critical": "#F87171",
        "High": "#FB923C",
        "Medium": "#FACC15",
        "Low": "#2DD4BF",
        "Informational": "#94A3B8",
    }
    color = lambda key: colors.HexColor(palette[key])
    generated_at = dt.datetime.now(dt.timezone.utc)
    generated_at_text = generated_at.strftime("%Y-%m-%d %H:%M UTC")

    vulns = db.query(Vulnerability).filter(Vulnerability.scan_id == scan.id).all()
    vulns.sort(key=lambda v: severity_rank(v.severity), reverse=True)
    counts = _severity_counts(vulns)

    filename = f"scan_{scan.id}_report_{theme}.pdf"
    os.makedirs(settings.REPORTS_DIR, exist_ok=True)
    path = os.path.join(settings.REPORTS_DIR, filename)

    doc = SimpleDocTemplate(
        path,
        pagesize=letter,
        topMargin=0.78 * inch,
        bottomMargin=0.58 * inch,
        leftMargin=0.62 * inch,
        rightMargin=0.62 * inch,
    )
    font_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "assets", "fonts"))
    heading_font_path = next(
        (
            candidate
            for candidate in (
                os.path.join(font_dir, "SpaceGrotesk-Bold.ttf"),
                os.path.join(os.environ.get("WINDIR", "C:\\Windows"), "Fonts", "segoeuib.ttf"),
            )
            if os.path.isfile(candidate)
        ),
        None,
    )
    body_font_path = next(
        (
            candidate
            for candidate in (
                os.path.join(font_dir, "Inter-Regular.ttf"),
                os.path.join(os.environ.get("WINDIR", "C:\\Windows"), "Fonts", "segoeui.ttf"),
            )
            if os.path.isfile(candidate)
        ),
        None,
    )
    body_bold_font_path = next(
        (
            candidate
            for candidate in (
                os.path.join(font_dir, "Inter-Bold.ttf"),
                os.path.join(os.environ.get("WINDIR", "C:\\Windows"), "Fonts", "segoeuib.ttf"),
            )
            if os.path.isfile(candidate)
        ),
        None,
    )
    heading_font = "Helvetica-Bold"
    body_font = "Helvetica"
    body_bold_font = "Helvetica-Bold"
    if heading_font_path:
        pdfmetrics.registerFont(TTFont("ReportHeading", heading_font_path))
        heading_font = "ReportHeading"
    if body_font_path:
        pdfmetrics.registerFont(TTFont("ReportBody", body_font_path))
        body_font = "ReportBody"
    if body_bold_font_path:
        pdfmetrics.registerFont(TTFont("ReportBody-Bold", body_bold_font_path))
        body_bold_font = "ReportBody-Bold"
    if body_font_path or body_bold_font_path:
        pdfmetrics.registerFontFamily(
            "ReportBody",
            normal=body_font,
            bold=body_bold_font,
            italic=body_font,
            boldItalic=body_bold_font,
        )

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "TitleCustom",
        parent=styles["Title"],
        fontName=heading_font,
        fontSize=21,
        leading=25,
        textColor=colors.white,
        alignment=0,
        spaceAfter=0,
    )
    h2 = ParagraphStyle(
        "H2Custom",
        parent=styles["Heading2"],
        fontName=heading_font,
        fontSize=12,
        leading=15,
        textColor=color("brand"),
        spaceBefore=13,
        spaceAfter=6,
        keepWithNext=True,
    )
    body = ParagraphStyle(
        "BodyCustom",
        parent=styles["BodyText"],
        fontName=body_font,
        fontSize=8.5,
        leading=12,
        textColor=color("text"),
        spaceAfter=4,
    )
    small = ParagraphStyle(
        "Small",
        parent=styles["BodyText"],
        fontSize=8,
        leading=11,
        textColor=color("muted"),
        spaceAfter=4,
    )
    hero_kicker = ParagraphStyle(
        "HeroKicker",
        parent=small,
        fontName=body_bold_font,
        fontSize=8,
        leading=10,
        textColor=colors.HexColor("#5EEAD4"),
        spaceAfter=5,
    )
    hero_title = ParagraphStyle(
        "HeroTitle",
        parent=title_style,
        fontSize=19,
        leading=23,
    )
    hero_meta = ParagraphStyle(
        "HeroMeta",
        parent=small,
        fontSize=8,
        leading=12,
        textColor=colors.HexColor(palette["hero_muted"]),
        spaceAfter=0,
    )
    hero_status = ParagraphStyle(
        "HeroStatus",
        parent=small,
        fontName=body_bold_font,
        fontSize=7,
        leading=10,
        alignment=2,
        textColor=colors.HexColor("#5EEAD4"),
        spaceAfter=5,
    )
    hero_id = ParagraphStyle(
        "HeroId",
        parent=small,
        fontName=body_bold_font,
        fontSize=9,
        leading=12,
        alignment=2,
        textColor=colors.white,
        spaceAfter=0,
    )
    tile_label = ParagraphStyle(
        "TileLabel",
        parent=small,
        fontName=body_bold_font,
        fontSize=7,
        leading=9,
        textColor=color("muted"),
        spaceAfter=3,
    )
    tile_value = ParagraphStyle(
        "TileValue",
        parent=body,
        fontName="Helvetica-Bold",
        fontSize=19,
        leading=22,
        textColor=color("text"),
        spaceAfter=0,
    )
    finding_title = ParagraphStyle(
        "FindingTitle",
        parent=styles["Heading3"],
        fontName="Helvetica-Bold",
        fontSize=10,
        leading=13,
        textColor=color("text"),
        spaceAfter=0,
    )
    finding_meta = ParagraphStyle(
        "FindingMeta",
        parent=small,
        fontSize=7.5,
        leading=10,
        textColor=color("muted"),
        spaceAfter=0,
        backColor=color("surface_alt"),
        borderColor=color("border"),
        borderWidth=0.45,
        borderPadding=6,
    )
    evidence_style = ParagraphStyle(
        "Evidence",
        parent=small,
        fontName="Courier",
        fontSize=7,
        leading=9,
        textColor=color("text"),
        spaceAfter=0,
        wordWrap="CJK",
        backColor=color("evidence"),
        borderColor=color("border"),
        borderWidth=0.45,
        borderPadding=7,
    )
    remediation_style = ParagraphStyle(
        "Remediation",
        parent=body,
        fontSize=8,
        leading=11,
        textColor=color("text"),
        spaceAfter=0,
        backColor=color("remediation"),
        borderColor=color("brand"),
        borderWidth=0.7,
        borderPadding=7,
    )
    class NumberedCanvas(Canvas):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self._saved_page_states = []

        def showPage(self):
            self._saved_page_states.append(dict(self.__dict__))
            self._startPage()

        def save(self):
            page_count = len(self._saved_page_states)
            for page_number, state in enumerate(self._saved_page_states, start=1):
                self.__dict__.update(state)
                self.saveState()
                self.setStrokeColor(color("border"))
                self.setLineWidth(0.55)
                self.line(doc.leftMargin, 0.42 * inch, letter[0] - doc.rightMargin, 0.42 * inch)
                self.setFont("Helvetica-Bold", 7)
                self.setFillColor(color("muted"))
                self.drawString(
                    doc.leftMargin,
                    0.27 * inch,
                    "CYBER-19  |  AUTHORISED TESTING ONLY",
                )
                self.setFont("Helvetica", 7)
                self.drawCentredString(letter[0] / 2, 0.27 * inch, f"REPORT GENERATED {generated_at_text}")
                self.drawRightString(
                    letter[0] - doc.rightMargin,
                    0.27 * inch,
                    f"PAGE {page_number} OF {page_count}",
                )
                self.restoreState()
                Canvas.showPage(self)
            Canvas.save(self)

    def paint_page(canvas, document):
        canvas.saveState()
        canvas.setFillColor(color("background"))
        canvas.rect(0, 0, letter[0], letter[1], stroke=0, fill=1)
        canvas.setFillColor(colors.HexColor(palette["hero"]))
        canvas.rect(0, letter[1] - 0.16 * inch, letter[0], 0.16 * inch, stroke=0, fill=1)
        canvas.setFillColor(colors.HexColor(palette["brand"]))
        canvas.rect(0, letter[1] - 0.16 * inch, 0.11 * inch, 0.16 * inch, stroke=0, fill=1)
        canvas.restoreState()

    elements = []
    hero = Table(
        [[
            [
                Paragraph("CYBER-19 —", hero_kicker),
                Paragraph("WEB APPLICATION SECURITY<br/>ASSESSMENT REPORT", hero_title),
                Spacer(1, 7),
                Paragraph(_xml_escape(scan.target_url), hero_meta),
            ],
            [
                Paragraph(_xml_escape(scan.status.value), hero_status),
                Paragraph(f"#{scan.id}", hero_id),
            ],
        ]],
        colWidths=[doc.width * 0.76, doc.width * 0.24],
    )
    hero.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor(palette["hero"])),
        ("BOX", (0, 0), (-1, -1), 0, colors.HexColor(palette["hero"])),
        ("LINEBEFORE", (0, 0), (0, -1), 4, color("brand")),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("ALIGN", (1, 0), (1, 0), "RIGHT"),
        ("LEFTPADDING", (0, 0), (-1, -1), 17),
        ("RIGHTPADDING", (0, 0), (-1, -1), 17),
        ("TOPPADDING", (0, 0), (-1, -1), 15),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 15),
    ]))
    elements.extend([Spacer(1, 5), hero, Spacer(1, 10)])

    def info_card(title, rows):
        card_rows = [[Paragraph(title, hero_kicker)]]
        card_rows.extend(
            [
                [
                    Paragraph(f"<b>{_xml_escape(label)}</b>", small),
                    Paragraph(_xml_escape(value), body),
                ]
                for label, value in rows
            ]
        )
        half_width = doc.width / 2 - 12
        table = Table(card_rows, colWidths=[half_width * 0.38, half_width * 0.62])
        table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1), color("surface")),
            ("BACKGROUND", (0, 0), (-1, 0), color("hero")),
            ("SPAN", (0, 0), (-1, 0)),
            ("LINEBELOW", (0, 1), (-1, -1), 0.4, color("border")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING", (0, 0), (-1, -1), 7),
            ("RIGHTPADDING", (0, 0), (-1, -1), 6),
            ("TOPPADDING", (0, 0), (-1, -1), 5),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ]))
        return table

    user_card = info_card("USER INFORMATION", [
        ("User Name", owner.name),
        ("User Email", owner.email),
        ("User ID", str(owner.id)),
    ])
    scan_card = info_card("SCAN INFORMATION", [
        ("Scan ID", str(scan.id)),
        ("Target URL", scan.target_url),
        ("Scan Date and Time", _format_report_datetime(scan.started_at or scan.created_at)),
        ("Scan Status", scan.status.value),
        ("Report Generation Date", generated_at_text),
    ])
    info_grid = Table([[user_card, scan_card]], colWidths=[doc.width / 2, doc.width / 2])
    info_grid.setStyle(TableStyle([
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 0),
        ("RIGHTPADDING", (0, 0), (-1, -1), 7),
        ("TOPPADDING", (0, 0), (-1, -1), 0),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 0),
    ]))
    elements.extend([info_grid, Spacer(1, 4)])

    elements.append(Paragraph("01  EXECUTIVE SUMMARY", h2))
    elements.append(Paragraph(
        f"The assessment of <b>{_xml_escape(scan.target_url)}</b> finished with status "
        f"<b>{_xml_escape(scan.status.value)}</b>. It identified <b>{len(vulns)}</b> vulnerabilities. "
        f"The scan inspected {scan.pages_discovered} pages and {scan.forms_discovered} forms.",
        body,
    ))

    elements.append(Paragraph("02  VULNERABILITY SEVERITY SUMMARY", h2))
    severity_tiles = []
    severity_tints = {
        "Critical": "#FEE2E2" if theme == "light" else "#3D202A",
        "High": "#FFEDD5" if theme == "light" else "#38291F",
        "Medium": "#FEF9C3" if theme == "light" else "#352F1D",
        "Low": "#CCFBF1" if theme == "light" else "#153B3A",
        "Informational": "#E2E8F0" if theme == "light" else "#253247",
    }
    count_style = ParagraphStyle(
        "SeverityCount",
        parent=tile_value,
        fontSize=16,
        leading=19,
    )
    severity_label_style = ParagraphStyle(
        "SeverityLabel",
        parent=tile_label,
        fontSize=6.5,
        leading=8,
        textColor=color("text"),
    )
    for severity, count in counts.items():
        tile = Table(
            [[Paragraph(severity.upper(), severity_label_style)], [Paragraph(str(count), count_style)]],
            colWidths=[doc.width / 5 - 8],
        )
        tile.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor(severity_tints[severity])),
            ("BOX", (0, 0), (-1, -1), 0.5, color("border")),
            ("LINEBEFORE", (0, 0), (0, -1), 2, colors.HexColor(severity_colors[severity])),
            ("LEFTPADDING", (0, 0), (-1, -1), 7),
            ("RIGHTPADDING", (0, 0), (-1, -1), 4),
            ("TOPPADDING", (0, 0), (0, 0), 7),
            ("BOTTOMPADDING", (0, 0), (0, 0), 1),
            ("TOPPADDING", (0, 1), (0, 1), 0),
            ("BOTTOMPADDING", (0, 1), (0, 1), 7),
        ]))
        severity_tiles.append(tile)
    severity_row = Table([severity_tiles], colWidths=[doc.width / 5] * 5)
    severity_row.setStyle(TableStyle([
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 0),
        ("RIGHTPADDING", (0, 0), (-1, -1), 5),
        ("TOPPADDING", (0, 0), (-1, -1), 0),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 0),
    ]))
    elements.extend([
        severity_row,
        Spacer(1, 5),
        _SeverityChart(
            counts,
            severity_colors,
            color("text"),
            color("muted"),
            color("border"),
        ),
    ])

    elements.append(Paragraph("03  SCAN CONFIGURATION", h2))
    config_data = [
        ["Scan ID", str(scan.id)],
        ["Target URL", scan.target_url],
        ["Scan Name", scan.name],
        ["Max Depth", str(scan.max_depth)],
        ["Max Pages", str(scan.max_pages)],
        ["Modules", scan.modules],
        ["Started", str(scan.started_at or "Not recorded")],
        ["Finished", str(scan.finished_at or "Not recorded")],
    ]
    config_rows = [
        [Paragraph(f"<b>{_xml_escape(label)}</b>", small), Paragraph(_xml_escape(value), body)]
        for label, value in config_data
    ]
    t = Table(config_rows, colWidths=[1.45 * inch, doc.width - 1.45 * inch], repeatRows=0)
    t.setStyle(TableStyle([
        ("LINEBELOW", (0, 0), (-1, -1), 0.45, color("border")),
        ("BACKGROUND", (0, 0), (-1, -1), color("surface")),
        ("BACKGROUND", (0, 0), (0, -1), color("surface_alt")),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("LEFTPADDING", (0, 0), (-1, -1), 8),
        ("RIGHTPADDING", (0, 0), (-1, -1), 8),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
    ]))
    elements.append(t)

    elements.append(Paragraph("04  FINDINGS SUMMARY", h2))
    summary_header = [
        Paragraph("<b>FINDING</b>", small),
        Paragraph("<b>TYPE</b>", small),
        Paragraph("<b>SEVERITY</b>", small),
        Paragraph("<b>AFFECTED URL</b>", small),
    ]
    summary_rows = [summary_header]
    for finding in vulns:
        sev_hex = severity_colors.get(finding.severity.value, palette["muted"])
        summary_rows.append([
            Paragraph(_xml_escape(finding.title), body),
            Paragraph(_xml_escape(finding.type), small),
            Paragraph(f'<font color="{sev_hex}"><b>{_xml_escape(finding.severity.value).upper()}</b></font>', small),
            Paragraph(_xml_escape(finding.url), ParagraphStyle(
                "SummaryUrl",
                parent=small,
                fontSize=7,
                leading=9,
                wordWrap="CJK",
            )),
        ])
    if not vulns:
        summary_rows.append([Paragraph("No findings recorded for this scan.", body), "", "", ""])
    summary_widths = [doc.width * .28, doc.width * .19, doc.width * .16, doc.width * .37]
    summary_table = LongTable(
        summary_rows,
        colWidths=summary_widths,
        repeatRows=1,
        splitByRow=1,
        hAlign="LEFT",
    )
    summary_table_style = [
        ("BACKGROUND", (0, 0), (-1, 0), color("label_background")),
        ("LINEBELOW", (0, 0), (-1, 0), 0.7, color("brand")),
        ("LINEBELOW", (0, 1), (-1, -1), 0.4, color("border")),
        ("BACKGROUND", (0, 1), (-1, -1), color("surface")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 7),
        ("RIGHTPADDING", (0, 0), (-1, -1), 6),
        ("TOPPADDING", (0, 0), (-1, -1), 7),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
    ]
    for row_index in range(2, len(summary_rows), 2):
        summary_table_style.append(("BACKGROUND", (0, row_index), (-1, row_index), color("surface_alt")))
    summary_table.setStyle(TableStyle(summary_table_style))
    elements.append(summary_table)

    elements.append(Paragraph("05  DETAILED FINDINGS", h2))
    if not vulns:
        elements.append(Paragraph("No vulnerabilities were detected in the executed checks.", body))
    for index, finding in enumerate(vulns, start=1):
        severity = finding.severity.value
        sev_hex = severity_colors.get(severity, palette["muted"])
        heading = Table(
            [[
                Paragraph(f"{index:02d}  {_xml_escape(finding.title)}", finding_title),
                Paragraph(f'<font color="{sev_hex}"><b>{_xml_escape(severity).upper()}</b></font>', finding_meta),
            ]],
            colWidths=[doc.width * .78, doc.width * .22],
        )
        heading.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1), color("surface_alt")),
            ("LINEBEFORE", (0, 0), (0, 0), 3, colors.HexColor(sev_hex)),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ("ALIGN", (1, 0), (1, 0), "RIGHT"),
            ("LEFTPADDING", (0, 0), (-1, -1), 9),
            ("RIGHTPADDING", (0, 0), (-1, -1), 8),
            ("TOPPADDING", (0, 0), (-1, -1), 8),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
        ]))
        details = [
            Paragraph(
                f"<b>URL</b>  {_xml_escape(finding.url)}<br/>"
                f"<b>Category</b>  {_xml_escape(_finding_category(finding))}"
                f"    <b>Type</b>  {_xml_escape(finding.type)}<br/>"
                f"<b>Method</b>  {_xml_escape(finding.method or '-')}"
                f"    <b>Parameter</b>  {_xml_escape(finding.parameter or '-')}"
                f"    <b>Confidence</b>  {_xml_escape(finding.confidence.value)}",
                finding_meta,
            ),
            Spacer(1, 5),
            Paragraph(f"<b>DESCRIPTION</b><br/>{_pdf_multiline(finding.description)}", body),
            Spacer(1, 3),
            Paragraph(f"<b>SECURITY IMPACT</b><br/>{_pdf_multiline(finding.impact)}", body),
            Spacer(1, 4),
            Paragraph(f"<b>OBSERVED EVIDENCE</b><br/>{_pdf_multiline(finding.evidence)}", evidence_style),
            Spacer(1, 5),
            Paragraph(
                f'<font color="{palette["brand"]}"><b>REMEDIATION</b></font><br/>'
                f"{_pdf_multiline(finding.remediation)}",
                remediation_style,
            ),
        ]
        if finding.references:
            details.extend([
                Spacer(1, 4),
                Paragraph(f"<b>REFERENCES</b><br/>{_pdf_multiline(finding.references)}", small),
            ])
        elements.extend([
            KeepTogether([Spacer(1, 5), heading, Spacer(1, 5), details[0]]),
            *details[1:],
            Spacer(1, 8),
        ])

    elements.append(Paragraph("06  REMEDIATION SUMMARY", h2))
    remediation_groups: dict[str, dict[str, list[str]]] = {
        severity: {} for severity in counts
    }
    for finding in vulns:
        category = _finding_category(finding)
        recommendations = remediation_groups[finding.severity.value].setdefault(category, [])
        if finding.remediation and finding.remediation not in recommendations:
            recommendations.append(finding.remediation)
    remediation_rows = [
        [
            Paragraph("<b>SEVERITY</b>", small),
            Paragraph("<b>CATEGORY</b>", small),
            Paragraph("<b>RECOMMENDED ACTION</b>", small),
        ]
    ]
    for severity in counts:
        for category, recommendations in remediation_groups[severity].items():
            action_text = "<br/>".join(
                f"- {_pdf_multiline(recommendation)}" for recommendation in recommendations
            )
            remediation_rows.append([
                Paragraph(
                    f'<font color="{severity_colors[severity]}"><b>{_xml_escape(severity).upper()}</b></font>',
                    small,
                ),
                Paragraph(_xml_escape(category), body),
                Paragraph(action_text, body),
            ])
    if not vulns:
        remediation_rows.append([
            Paragraph("—", small),
            Paragraph("No findings", body),
            Paragraph("No finding-specific remediation actions were identified for this scan.", body),
        ])
    remediation_table = LongTable(
        remediation_rows,
        colWidths=[doc.width * 0.18, doc.width * 0.24, doc.width * 0.58],
        repeatRows=1,
        splitByRow=1,
    )
    remediation_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), color("label_background")),
        ("LINEBELOW", (0, 0), (-1, 0), 0.7, color("brand")),
        ("LINEBELOW", (0, 1), (-1, -1), 0.4, color("border")),
        ("BACKGROUND", (0, 1), (-1, -1), color("surface")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 7),
        ("RIGHTPADDING", (0, 0), (-1, -1), 6),
        ("TOPPADDING", (0, 0), (-1, -1), 7),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
    ]))
    elements.append(remediation_table)

    elements.append(Paragraph("07  METHODOLOGY", h2))
    elements.append(Paragraph(
        "Bounded testing of the selected modules listed in Scan Configuration. Available checks include "
        "HTML reflection, reproducible database errors, fixed two-account resource comparisons, and "
        "passive configuration observations. Unselected modules are outside this report's coverage.",
        body,
    ))
    elements.append(Paragraph("08  LIMITATIONS", h2))
    elements.append(Paragraph(
        "Automated scanning cannot detect all vulnerability classes (e.g. business logic flaws). "
        "Manual verification and supplemental testing is recommended.",
        body,
    ))
    closing = Table(
        [[Paragraph(
            "<b>IMPORTANT</b><br/>This report documents automated observations only. "
            "Verify findings manually and use it only for authorised security testing.",
            body,
        )]],
        colWidths=[doc.width],
    )
    closing.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), color("label_background")),
        ("LINEBEFORE", (0, 0), (0, -1), 3, color("brand")),
        ("LEFTPADDING", (0, 0), (-1, -1), 10),
        ("RIGHTPADDING", (0, 0), (-1, -1), 10),
        ("TOPPADDING", (0, 0), (-1, -1), 9),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
    ]))
    elements.extend([Spacer(1, 10), closing])

    doc.build(
        elements,
        onFirstPage=paint_page,
        onLaterPages=paint_page,
        canvasmaker=NumberedCanvas,
    )

    report = db.query(Report).filter_by(scan_id=scan.id, format="pdf").first()
    report = report or Report(scan_id=scan.id, format="pdf", file_path=path)
    report.file_path = path
    db.add(report)
    db.commit()
    return path
