import json
import re
import sys
from collections import Counter
from pathlib import Path
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.pdfgen.canvas import Canvas
from reportlab.platypus import CondPageBreak, PageBreak, Paragraph, Preformatted, SimpleDocTemplate, Spacer, Table, TableStyle

if not getattr(sys, 'frozen', False):
    sys.path.append(str(Path(__file__).resolve().parents[3]))

from framework.release_info import RELEASE_VERSION


ABBREVIATIONS = (
    ('ASCII', 'American Standard Code for Information Interchange'),
    ('CIP', 'Common Industrial Protocol'),
    ('CISA', 'Cybersecurity and Infrastructure Security Agency'),
    ('CLI', 'Command-line interface'),
    ('CPF', 'Common Packet Format'),
    ('CVE', 'Common Vulnerabilities and Exposures'),
    ('DTLS', 'Datagram Transport Layer Security'),
    ('ENIP', 'EtherNet/IP encapsulation test identifier'),
    ('FUZ', 'Fuzz test identifier'),
    ('NIST', 'National Institute of Standards and Technology'),
    ('ODVA', 'ODVA, the industrial automation standards organization'),
    ('SHA-256', 'Secure Hash Algorithm, 256-bit'),
    ('TCP', 'Transmission Control Protocol'),
    ('TLS', 'Transport Layer Security'),
    ('UDP', 'User Datagram Protocol'),
    ('UTC', 'Coordinated Universal Time'),
    ('VLAN', 'Virtual Local Area Network'),
)

# Layout and colours match the USB suite report so both applications read the same way.
MARGIN = 18 * mm
CONTENT_WIDTH = A4[0] - 2 * MARGIN
RULE_COLOR = colors.HexColor('#CBD6E2')
HEADER_COLOR = colors.HexColor('#243247')
LABEL_COLOR = colors.HexColor('#E8EEF5')
GREEN, RED, AMBER, BLUE, SLATE, GREY = (colors.HexColor(value) for value in (
    '#17643B', '#A02121', '#914500', '#075C73', '#3E5870', '#4F5963'))
RESULT_COLORS = {
    'PASS': GREEN, 'FAIL': RED, 'INCONCLUSIVE': AMBER, 'ACCESS DENIED': AMBER, 'UNSUPPORTED': SLATE,
    'OBSERVED': BLUE, 'SKIPPED': SLATE,
}
RESULT_MEANINGS = {
    'PASS': 'The specific protocol check met its criteria.',
    'FAIL': 'Unexpected protocol result; needs review, not a confirmed vulnerability.',
    'INCONCLUSIVE': 'No clear answer was obtained.',
    'ACCESS DENIED': 'The device refused the request.',
    'UNSUPPORTED': 'The device does not support the request; not a finding.',
    'OBSERVED': 'Response or action recorded; no pass/fail criterion.',
    'SKIPPED': 'The check was not run.',
}
STATE_COLORS = {
    'matches_expectation': GREEN, 'control_verified': GREEN, 'policy_violation': RED,
    'finding_recorded': RED, 'needs_review': AMBER, 'not_assessed': SLATE,
}
# A table row cannot continue on the next page, so long values use several rows.
MAX_CELL_CHARACTERS = 1200
MAX_CELL_LINES = 40
MAX_ACTION_CHARACTERS = 400


def _value(value) -> str:
    if value is None:
        return 'Not available'
    if isinstance(value, (dict, list, tuple)):
        return json.dumps(value, ensure_ascii=True, sort_keys=True)
    if isinstance(value, bool):
        return 'Yes' if value else 'No'
    return ''.join(
        f'\\u{ord(char):04x}' if ord(char) < 32 and char != '\n'
        else char.encode('cp1252', 'backslashreplace').decode('cp1252')
        for char in str(value)
    )


def _result_label(item: dict) -> str:
    status = item['status']
    if status == 'not_run':
        return 'SKIPPED'
    if status in ('protocol_anomaly', 'device_unresponsive'):
        return 'FAIL'
    if status == 'observed':
        identifier = item['id']
        if identifier.startswith('CIP-') or identifier in ('ENIP-01', 'ENIP-02', 'ENIP-03', 'ENIP-04', 'ENIP-06'):
            return 'PASS'
        if identifier.startswith('WRITE-') and item.get('write_attempted') and item.get('readback_verified'):
            return 'PASS'
        return 'OBSERVED'
    return status.replace('_', ' ').upper()


def read_report_metadata(path: Path) -> tuple[str, str, str] | None:
    """Return (result, tests, target) stored in a report's PDF properties, or None for other files."""
    try:
        match = re.search(rb'/Keywords \(MSOL-EIP\|([^()|\\]*)\|([^()|\\]*)\|([^()|\\]*)\)', path.read_bytes())
    except OSError:
        return None
    return tuple(value.decode('latin-1') for value in match.groups()) if match else None


def _hex_ascii_lines(value: str) -> list[str]:
    data = bytes.fromhex(value)
    lines = []
    for offset in range(0, len(data), 16):
        chunk = data[offset:offset + 16]
        hexadecimal = ' '.join(f'{byte:02X}' for byte in chunk)
        ascii_text = ''.join(chr(byte) if 32 <= byte <= 126 else '.' for byte in chunk)
        lines.append(f'{offset:08X}  {hexadecimal:<47}  |{ascii_text}|')
    return lines


def _cell_parts(text: str) -> list[str]:
    lines = text.split('\n')
    blocks = ['\n'.join(lines[index:index + MAX_CELL_LINES]) for index in range(0, len(lines), MAX_CELL_LINES)]
    return [block[start:start + MAX_CELL_CHARACTERS] for block in blocks
            for start in range(0, max(1, len(block)), MAX_CELL_CHARACTERS)]


def _overall_result(report: dict, results: list[dict]) -> tuple[str, str, object]:
    """Summarize recorded results only; this is never a device security verdict."""
    run = report['live_test_run']
    if not run:
        if report['scope']['mode'] == 'sample':
            return 'Synthetic sample', 'SYNTHETIC SAMPLE DATA - not evidence from a real device.', GREY
        return 'No test results', 'No live test suite results are available. See the outcome below.', GREY
    labels = {_result_label(item) for item in results}
    if 'FAIL' in labels or report['security_policy']['policy_violation_count']:
        return ('Overall result: FAIL', 'An unexpected protocol result or policy violation needs review. '
                'This is not a confirmed vulnerability.', RED)
    if run['outcome'] == 'cancelled':
        return 'Overall result: CANCELLED', 'The run was stopped before it finished.', GREY
    if run['outcome'] != 'completed':
        return 'Overall result: INCOMPLETE', 'The run ended early. This does not show that the device is secure.', AMBER
    if 'INCONCLUSIVE' in labels or run.get('device_state_unverified'):
        return 'Overall result: INCONCLUSIVE', 'At least one check gave no clear answer.', AMBER
    if 'PASS' in labels and 'ACCESS DENIED' not in labels:
        return ('Overall result: PASS', 'The evaluated protocol checks passed. '
                'This does not establish that the device is secure.', GREEN)
    return ('Overall result: COMPLETED', 'The checks finished, but not every one has a pass/fail result. '
            'Review the results below.', BLUE)


class _NumberedCanvas(Canvas):
    """Defer page output so the footer can show the total page count."""

    def __init__(self, *args, footer='', **kwargs):
        super().__init__(*args, **kwargs)
        self._footer = footer
        self._pages = []

    def showPage(self):
        self._pages.append(dict(self.__dict__))
        self._startPage()

    def save(self):
        total = len(self._pages)
        for number, page in enumerate(self._pages, 1):
            self.__dict__.update(page)
            self.setStrokeColor(RULE_COLOR)
            self.line(MARGIN, 14 * mm, A4[0] - MARGIN, 14 * mm)
            self.setFillColor(colors.HexColor('#52657A'))
            self.setFont('Helvetica', 8)
            self.drawString(MARGIN, 10 * mm, self._footer)
            self.drawRightString(A4[0] - MARGIN, 10 * mm, f'Page {number} of {total}')
            super().showPage()
        super().save()


class _PdfReport:
    """Shared layout: banner, compact tables and numbered footer."""

    def __init__(self) -> None:
        self.story = []
        self.texts = []
        base = getSampleStyleSheet()
        body = ParagraphStyle('Body', parent=base['Normal'], fontSize=9, leading=11.5, textColor=HEADER_COLOR)
        bold = ParagraphStyle('Bold', parent=body, fontName='Helvetica-Bold')
        self.styles = {
            'Title': ParagraphStyle('ReportTitle', parent=base['Title'], fontSize=18, leading=22,
                                    alignment=0, spaceAfter=6, textColor=HEADER_COLOR),
            'Heading2': ParagraphStyle('Section', parent=base['Heading2'], fontSize=13, leading=16,
                                       spaceBefore=12, spaceAfter=5, textColor=HEADER_COLOR),
            'Heading3': ParagraphStyle('Subsection', parent=base['Heading3'], fontSize=10, leading=13,
                                       spaceBefore=8, spaceAfter=3, textColor=HEADER_COLOR),
            'Normal': body,
            'Bold': bold,
            'White': ParagraphStyle('White', parent=bold, textColor=colors.white),
            'Banner': ParagraphStyle('Banner', parent=bold, fontSize=16, leading=20, textColor=colors.white),
            'BannerText': ParagraphStyle('BannerText', parent=body, textColor=colors.white),
            'PacketHex': ParagraphStyle('PacketHex', parent=base['Code'], fontName='Courier', fontSize=9.5,
                                        leading=12, leftIndent=0, spaceAfter=4),
        }

    def cell(self, value, style='Normal'):
        raw = _value(value)
        self.texts.append(raw)
        return Paragraph(escape(raw).replace('\n', '<br/>') or ' ', self.styles[style])

    def text(self, value, style='Normal'):
        self.story.append(self.cell(value, style))
        if style in ('Normal', 'Title'):
            self.story.append(Spacer(1, 4))

    def heading(self, value, level=2):
        # Keep a heading with the first rows below it.
        self.story.append(CondPageBreak(30 * mm if level == 2 else 22 * mm))
        self.text(value, f'Heading{level}')

    def table(self, rows, widths, commands=(), header=True):
        table = Table(rows, colWidths=[CONTENT_WIDTH * width for width in widths],
                      repeatRows=1 if header else 0, hAlign='LEFT')
        table.setStyle(TableStyle([
            *([('BACKGROUND', (0, 0), (-1, 0), HEADER_COLOR)] if header else []),
            ('GRID', (0, 0), (-1, -1), 0.4, RULE_COLOR),
            ('VALIGN', (0, 0), (-1, -1), 'TOP'),
            ('TOPPADDING', (0, 0), (-1, -1), 3), ('BOTTOMPADDING', (0, 0), (-1, -1), 3),
            ('LEFTPADDING', (0, 0), (-1, -1), 5), ('RIGHTPADDING', (0, 0), (-1, -1), 5),
            *commands,
        ]))
        self.story.extend((table, Spacer(1, 6)))

    def outcome_table(self, headers, rows, widths):
        """Add rows of (check, outcome, colour, content...) with a coloured outcome cell."""
        cells = [[self.cell(name, 'White') for name in headers]]
        commands = []
        for check, outcome, color, *content in rows:
            commands.append(('BACKGROUND', (1, len(cells)), (1, len(cells)), color))
            cells.append([self.cell(check), self.cell(outcome, 'White'),
                          *(item if isinstance(item, list) else self.cell(item) for item in content)])
        self.table(cells, widths, commands)

    def facts(self, pairs):
        """Add label/value rows, pairing short values side by side."""
        rows = []
        commands = [('BACKGROUND', (0, 0), (0, -1), LABEL_COLOR)]
        open_row = False
        for label, value in pairs:
            label, text = _value(label), _value(value)
            label = label[:1].upper() + label[1:]
            if len(label) <= 40 and len(text) <= 28 and '\n' not in text:
                pair = [self.cell(label, 'Bold'), self.cell(text)]
                if open_row:
                    rows[-1][2:] = pair
                    commands.append(('BACKGROUND', (2, len(rows) - 1), (2, len(rows) - 1), LABEL_COLOR))
                else:
                    rows.append([*pair, '', ''])
                open_row = not open_row
                continue
            if open_row:
                commands.append(('SPAN', (1, len(rows) - 1), (3, len(rows) - 1)))
            open_row = False
            for index, part in enumerate(_cell_parts(text)):
                commands.append(('SPAN', (1, len(rows)), (3, len(rows))))
                rows.append([self.cell('(continued)' if index else label, 'Bold'), self.cell(part), '', ''])
        if open_row:
            commands.append(('SPAN', (1, len(rows) - 1), (3, len(rows) - 1)))
        self.table(rows, (0.24, 0.26, 0.24, 0.26), commands, header=False)

    def banner(self, title, detail, color):
        self.table([[[self.cell(title, 'Banner'), self.cell(detail, 'BannerText')]]], (1,), [
            ('BACKGROUND', (0, 0), (-1, -1), color),
            ('LEFTPADDING', (0, 0), (-1, -1), 12),
            ('TOPPADDING', (0, 0), (-1, -1), 8), ('BOTTOMPADDING', (0, 0), (-1, -1), 9),
        ], header=False)

    def abbreviations(self):
        """List only the abbreviations that this report uses."""
        content = '\n'.join(self.texts)
        used = [pair for pair in ABBREVIATIONS
                if re.search(r'(?<![A-Za-z0-9])' + re.escape(pair[0]) + r'(?![A-Za-z0-9])', content)]
        if not used:
            return
        self.heading('Abbreviations')
        rows = [[self.cell(value, 'White') for value in ('Short form', 'Meaning') * 2]]
        for index in range(0, len(used), 2):
            left, right = used[index], used[index + 1] if index + 1 < len(used) else ('', '')
            rows.append([self.cell(left[0], 'Bold'), self.cell(left[1]),
                         self.cell(right[0], 'Bold'), self.cell(right[1])])
        self.table(rows, (0.13, 0.37, 0.13, 0.37))

    def save(self, path, title, footer, keywords=''):
        SimpleDocTemplate(
            str(path), pagesize=A4, title=title, keywords=keywords,
            leftMargin=MARGIN - 6, rightMargin=MARGIN - 6,  # The page frame adds 6 points of padding.
            topMargin=16 * mm, bottomMargin=20 * mm,
        ).build(self.story, canvasmaker=lambda *args, **kwargs: _NumberedCanvas(*args, footer=footer, **kwargs))


def _action_rows(report: dict, results: list[dict]) -> list[tuple]:
    """Collect (subject, outcome, colour, reason, next step) for everything that needs a person."""
    run = report['live_test_run']
    policy = report['security_policy']
    expected_denials = {check['test_id'] for check in policy['checks']
                        if check['status'] == 'matches_expectation' and check['expected_access'] == 'deny'}
    actions = []
    if run and run.get('device_state_unverified'):
        actions.append(('Device state', 'UNVERIFIED', RED, 'WARNING: Post-write metadata state is unverified.',
                        'Inspect the device; no automatic recovery was attempted.'))
    if run and run['outcome'] != 'completed':
        actions.append(('Test run', run['outcome'].upper(), AMBER,
                        'The run did not finish; the outcome in the run summary gives the reason.',
                        'Resolve the cause, then repeat the skipped checks if still approved.'))
    for item in report['developer_review_candidates']:
        if 'field' in item:
            actions.append((f"Identity consistency: {item['field']}", 'REVIEW', AMBER,
                            f"ListIdentity: {item['list_identity_value']}; CIP read: {item['cip_value']}.",
                            'Check whether a gateway or changing state explains the difference.'))
        else:
            actions.append((f"{item['test_id']} - {item['title']}", 'FAIL', RED,
                            f"{item['actual']}\n{item['classification']}", item['next_action']))
    for item in results:
        if item['status'] == 'inconclusive':
            actions.append((f"{item['id']} - {item['title']}", 'INCONCLUSIVE', AMBER, item['detail'],
                            'Review the evidence and connection, then repeat the check if still approved.'))
        elif item['status'] == 'access_denied' and item['id'] not in expected_denials:
            actions.append((f"{item['id']} - {item['title']}", 'ACCESS DENIED', AMBER, item['detail'],
                            'Confirm that this denial matches the approved access policy.'))
    for check in policy['checks']:
        if check['status'] in ('policy_violation', 'needs_review'):
            actions.append((f"Access policy: {check['test_id']}", check['status'].replace('_', ' ').title(),
                            STATE_COLORS[check['status']], check['detail'],
                            'Compare the device configuration with the supplied policy.'))
    for check in (report.get('cip_security') or {}).get('checks', []):
        if check['status'] != 'control_verified':
            actions.append((f"Certificate: {check['subject']}", check['status'].replace('_', ' ').title(),
                            STATE_COLORS[check['status']], check['detail'],
                            'Confirm the certificate on the device and renew or correct it.'))
    return actions


def _shorten(value: str) -> str:
    value = _value(value)
    return value if len(value) <= MAX_ACTION_CHARACTERS else (
        f'{value[:MAX_ACTION_CHARACTERS]}... (full text in Detailed evidence)')


def save_pdf(path: str, report: dict, *, include_packet_evidence: bool = True) -> None:
    """Lead with the outcome and required actions; keep full evidence after them."""
    scope = report['scope']
    run = report['live_test_run']
    title = 'EtherNet/IP Assessment Report'
    pdf = _PdfReport()

    selected_cases = []
    results = []
    if run:
        selected_cases = (run.get('selected_cases') or
                          ([run['selected_case']] if run.get('selected_case') else []))
        included = set(selected_cases) | set(run.get('supporting_cases', []))
        results = [item for item in run['test_results'] if not selected_cases or item['id'] in included]
    if not selected_cases:
        selection = ('Default baseline' if run and run.get('suite') == 'bounded-identity-baseline-v1' else
                     'All tests in this suite' if run else 'No live test suite')
    elif len(selected_cases) <= 4:
        selection = ', '.join(selected_cases)
    else:
        selection = f'{len(selected_cases)} selected tests'

    pdf.text(title, 'Title')
    overall = _overall_result(report, results)
    pdf.banner(*overall)

    pdf.heading('Run summary')
    summary = [
        ('Target', scope['target']), ('Transport', scope['transport']),
        ('Tests', selection), ('Mode', scope['mode']),
        ('Duration', f"{run['elapsed_ms'] / 1000:.1f} s" if run else 'Not available'),
        ('Tool version', f'v{RELEASE_VERSION}'),
        ('Operator / scope', scope['operator_and_scope']),
        ('Outcome', scope['outcome']),
        ('Started (UTC)', run.get('started_at_utc') if run else scope.get('observed_at_utc')),
        ('Completed (UTC)', run.get('completed_at_utc') if run else scope.get('completed_at_utc')),
    ]
    if run and run.get('stop_reason') and run['stop_reason'] not in scope['outcome']:
        summary.append(('Stop reason', run['stop_reason']))
    pdf.facts(summary)
    if run and run['suite'] == 'bounded-identity-write-denial-v1':
        pdf.text('LIVE WRITE-DENIAL CHECKS - operator attested isolated bench and separate write authorization. '
                 'Only existing Identity values are sent back. No process or arbitrary configuration writes.', 'Bold')

    if results:
        labels = [_result_label(item) for item in results]
        counts = Counter(labels)
        shown = ('PASS', 'FAIL', 'INCONCLUSIVE', 'OBSERVED', 'SKIPPED')
        other = sum(count for label, count in counts.items() if label not in shown)
        pdf.table([
            [pdf.cell(name, 'White') for name in (*shown, 'OTHER')],
            [pdf.cell(count, 'Bold') for count in (*(counts[name] for name in shown), other)],
        ], (0.15, 0.15, 0.20, 0.17, 0.17, 0.16), [
            ('BACKGROUND', (index, 0), (index, 0), RESULT_COLORS[name]) for index, name in enumerate(shown)
        ])
        if other:
            pdf.text('Other counts requests that the device denied or does not support.')
        pdf.heading('Checks at a glance')
        pdf.outcome_table(
            ('Check', 'Result', 'What it means'),
            [(f"{item['id']} - {item['title']}", label, RESULT_COLORS.get(label, SLATE),
              RESULT_MEANINGS.get(label, 'Review the detailed evidence.')) for item, label in zip(results, labels)],
            (0.42, 0.18, 0.40))

    pdf.heading('Action required')
    actions = _action_rows(report, results)
    if actions:
        pdf.outcome_table(
            ('Item', 'Result', 'Reason and next step'),
            [(_shorten(subject), outcome, color,
              [pdf.cell(_shorten(reason)), pdf.cell(f'Next step: {step}', 'Bold')])
             for subject, outcome, color, reason, step in actions],
            (0.30, 0.18, 0.52))
    else:
        pdf.text('No item needing action was recorded. This does not establish that the target is secure.')
    pdf.text('Results describe the specific checks performed, not overall device security. '
             'A timeout, denial, or skipped test is inconclusive, not proof of security.')

    pdf.heading('Device details')
    identities = report['identities']
    device = [(f'Identity {index} / {key.replace("_", " ")}' if len(identities) > 1 else key.replace('_', ' '), value)
              for index, identity in enumerate(identities, 1) for key, value in identity.items()]
    if run and run.get('attribute_values'):
        identity = identities[0] if len(identities) == 1 else {}
        device.extend((f'CIP read / {key.replace("_", " ")}', value)
                      for key, value in run['attribute_values'].items()
                      if key not in identity or identity[key] != value)
    if device:
        pdf.facts(device)
    else:
        pdf.text('No device identity was obtained.')

    pdf.heading('Detailed evidence')
    if results:
        shared_not_run = run['stop_reason'] if run.get('stop_reason') and not run.get('exchanges') else None
        evidence = []
        for item in results:
            details = item['detail']
            if shared_not_run and item['status'] == 'not_run' and details == shared_not_run:
                details = 'See run outcome.'
            for key, label in (('value', 'Value'), ('general_status', 'CIP status'),
                               ('encapsulation_status', 'Encapsulation status')):
                if key in item:
                    details += f'\n{label}: {_value(item[key])}'
            if item.get('exchange_indices'):
                details += f"\nPacket exchange: {', '.join(map(str, item['exchange_indices']))}"
            evidence.append((f"{item['id']} - {_result_label(item)}", details))
        pdf.facts(evidence)
    for item in report['observations']:
        pdf.facts([('Observation', item['summary']), ('Classification', item['classification']),
                   ('Limits', item['limits'])])
    if not results and not report['observations']:
        pdf.text('No live test evidence was recorded.')

    policy = report['security_policy']
    if policy['profile']:
        profile = policy['profile']
        pdf.heading('Read-access security policy', 3)
        pdf.facts([('Profile', profile['name']), ('Policy reference', profile['policy_reference']),
                   ('Declared source network', profile['network_vantage'])])
        pdf.outcome_table(
            ('Test / expected access', 'Assessment', 'Evidence interpretation'),
            [(f"{check['test_id']} / {check['expected_access']}", check['status'].replace('_', ' ').title(),
              STATE_COLORS[check['status']], check['detail'])
             for check in policy['checks'] if check['expected_access'] != 'unspecified'],
            (0.24, 0.20, 0.56))
        pdf.text(policy['limitations'])
    elif run:
        pdf.text('Read-access security expectations were not assessed; no approved access rules were supplied. '
                 'Identity reads and successful session registration are not security bugs by themselves.')

    cip_security = report.get('cip_security')
    if cip_security and cip_security['evidence']:
        evidence = cip_security['evidence']
        pdf.heading('CIP Security configuration evidence', 3)
        pdf.facts([('Evidence', evidence['name']), ('Reference', evidence['evidence_reference']),
                   ('Source', evidence['source']), ('Target', evidence['target']),
                   ('Summary', cip_security['summary'])])
        for check in cip_security['checks']:
            pdf.outcome_table(('Certificate', 'Validity', 'Lifecycle evidence'), [(
                _shorten(check['subject']), check['status'].replace('_', ' ').title(), STATE_COLORS[check['status']],
                f"{check['detail']}\nValid: {check['not_before_utc']} to {check['not_after_utc']}")],
                (0.36, 0.18, 0.46))
            pdf.facts([('Issuer', check['issuer']), ('SHA-256', check['sha256_fingerprint'])])
        pdf.text(cip_security['limitations'])

    reviewed = [item for item in report['attack_surface_reviews'] if item['status'] != 'Not assessed']
    if reviewed:
        pdf.heading('Attack surface reviews', 3)
        pdf.facts([pair for item in reviewed for pair in (
            (f"{item['identifier']} decision", f"{item['title']}: {item['status']}"),
            ('Evidence / rationale', item['evidence']))])

    if run and run['exchanges']:
        pdf.facts([('Packet evidence SHA-256', run.get('evidence_sha256'))])
        pdf.text('The digest is not a signature. Packet bytes are sensitive evidence.')

    if include_packet_evidence and run and run['exchanges']:
        pdf.story.append(PageBreak())
        pdf.heading('Packet evidence appendix')
        pdf.text('Hex shows the recorded bytes; ASCII shows printable characters only. '
                 'A dot represents a non-printable byte. Request bytes may have been attempted but not fully sent.')
        for index, exchange in enumerate(run['exchanges']):
            related = [item['id'] for item in run['test_results'] if index in item.get('exchange_indices', [])]
            pdf.heading(f"Exchange {index} - {', '.join(related) or 'Session/support'} - "
                        f"{exchange.get('transport', 'TCP')} {exchange.get('destination') or '44818'} - "
                        f"{exchange.get('command', 'Unknown command')} - {exchange.get('elapsed_ms', 'n/a')} ms", 3)
            pdf.text(f"UTC: {exchange.get('timestamp_utc', 'Not available')} | "
                     f"Error: {exchange.get('error') or 'None'}")
            for key in ('request_hex', 'response_hex'):
                value = exchange.get(key)
                if value:
                    label = 'Request (sent or attempted)' if key == 'request_hex' else 'Response received'
                    pdf.text(f'{label} ({len(bytes.fromhex(value))} bytes) - offset / hex / ASCII:')
                    pdf.story.append(Preformatted('\n'.join(_hex_ascii_lines(value)), pdf.styles['PacketHex']))
                elif key == 'response_hex':
                    pdf.text('Response: ' + ('No response expected.' if exchange.get('response_expected') is False
                                             else 'No response bytes recorded.'))

    if results:
        pdf.heading('Appendix: result meanings')
        pdf.facts(RESULT_MEANINGS.items())
    if any(re.search(r'\\(?:u[0-9a-f]{4}|U[0-9a-f]{8}|x[0-9a-f]{2})', text) for text in pdf.texts):
        pdf.text('Characters that the PDF font cannot show appear as Unicode escapes.')
    pdf.abbreviations()
    pdf.save(path, title, f"Confidential test evidence | Target {scope['target']}",
             # Read back by the Report Center.
             f"MSOL-EIP|{overall[0].removeprefix('Overall result: ')}|{selection}|{scope['target']}")


def save_write_simulation_pdf(path: str, simulation: dict) -> None:
    title = 'Offline Write-Test Simulation'
    pdf = _PdfReport()
    pdf.text(title, 'Title')
    pdf.banner('Synthetic only - no device tested', simulation['notice'], GREY)
    pdf.heading('Summary')
    pdf.facts([('Scope', simulation['scope']), ('Started (UTC)', simulation['started_at_utc']),
               ('Completed (UTC)', simulation['completed_at_utc']), ('Tool version', f'v{RELEASE_VERSION}')])
    pdf.text('All operations below are simulated memory changes, not real-device security findings.')
    pdf.heading('Scenarios at a glance')
    pdf.outcome_table(
        ('Scenario', 'Simulation result', 'Value / restoration'),
        [(f"{result['id']} - {result['title']}", result['outcome'],
          GREEN if result['outcome'] == 'matches_expectation' else RED,
          f"Expected access: {result['expected_access']}\nOriginal: {result['original_value']}; "
          f"requested: {result['test_value']}; read-back: {result['observed_value']}; "
          f"final: {result['final_value']}; restoration: {result['restoration']}")
         for result in simulation['results']], (0.32, 0.24, 0.44))
    pdf.heading('Simulated steps')
    for result in simulation['results']:
        pdf.heading(result['id'], 3)
        for step in result['trace']:
            pdf.text(step)
    pdf.save(path, title, 'SYNTHETIC ONLY - NO DEVICE TESTED')
