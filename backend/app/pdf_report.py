"""Generate a local, text-only PDF; never resolve links or embed submitted content as HTML."""
from io import BytesIO
from xml.sax.saxutils import escape
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib.pagesizes import A4
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer


def render_pdf(report):
    output = BytesIO()
    styles = getSampleStyleSheet()
    styles['Title'].textColor = colors.HexColor('#795b28')
    story = []
    def line(value, style='BodyText'):
        # Paragraph interprets markup; escape every user-controlled string.
        story.append(Paragraph(escape(str(value)), styles[style]))
        story.append(Spacer(1, 5))
    line('ATHENA AI | Investigation report', 'Title')
    line(f'Verdict: {report.verdict.label.upper()} | Risk: {report.verdict.risk_score}/100', 'Heading2')
    line(f'Confidence: {report.confidence} | Coverage: {report.coverage} | Policy: {report.policy_version}')
    line(f'Input: {report.kind} | SHA-256: {report.sha256}')
    line('Automated assessment, not a guarantee of safety. Verify independently.')
    line('Risk contributions', 'Heading2')
    for name, value in report.risk_breakdown.items():
        line(f'{name}: +{value}')
    line('Assessment', 'Heading2')
    for reason in report.verdict.reasons:
        line(reason)
    if report.limitations:
        line('Investigation limitations', 'Heading2')
        for limitation in report.limitations:
            line(limitation)
    if report.analyst_opinions:
        line('AI advisory assessments (not independently verified)', 'Heading2')
        for opinion in report.analyst_opinions:
            line(f"{opinion.get('model')}: {opinion.get('label')}")
            for quote in opinion.get('evidence_quotes', []):
                line(f'Input excerpt: {quote}')
    line('Security findings', 'Heading2')
    for finding in report.findings:
        line(f'[{finding.severity}] {finding.tool}: {finding.detail}')
    line('Retrieved guidance', 'Heading2')
    if not report.intel:
        line('No guidance recorded.')
    for note in report.intel:
        line(f'{note.id}: {note.title} — {note.text}')
    line('Recommended precautions', 'Heading2')
    line('Verify unexpected requests through an independent, trusted channel. Do not share credentials or make payments based solely on submitted content.')
    line('Execution', 'Heading2')
    line(f'Model: {report.model} | Additional passes: {report.loops}')
    for name, seconds in report.timings.items():
        line(f'{name}: {seconds:.3f} s')
    def footer(canvas, doc):
        canvas.setFillColor(colors.HexColor('#795b28'))
        canvas.setFont('Helvetica', 9)
        canvas.drawString(42, 24, 'ATHENA AI | Confidential investigation')
        canvas.drawRightString(A4[0]-42, 24, str(doc.page))
    SimpleDocTemplate(output, pagesize=A4, rightMargin=42, leftMargin=42, bottomMargin=42).build(story, onFirstPage=footer, onLaterPages=footer)
    return output.getvalue()
