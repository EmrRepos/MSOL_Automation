import json
import re
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import PageBreak, Paragraph, Preformatted, SimpleDocTemplate, Spacer, Table, TableStyle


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
    ('UTC', 'Coordinated Universal Time'),
    ('VLAN', 'Virtual Local Area Network'),
)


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


def _footer(canvas, document) -> None:
    canvas.saveState()
    canvas.setFont('Helvetica', 9)
    canvas.drawRightString(A4[0] - 18 * mm, 12 * mm, f'Page {document.page}')
    canvas.restoreState()


def _result_label(item: dict) -> str:
    status = item['status']
    if status == 'not_run':
        return 'SKIPPED'
    if status == 'protocol_anomaly':
        return 'FAIL'
    if status == 'observed':
        identifier = item['id']
        if identifier.startswith('CIP-') or identifier in ('ENIP-01', 'ENIP-02', 'ENIP-03', 'ENIP-04'):
            return 'PASS'
        if identifier.startswith('WRITE-') and item.get('write_attempted') and item.get('readback_verified'):
            return 'PASS'
        return 'OBSERVED'
    return status.replace('_', ' ').upper()


def _hex_ascii_lines(value: str) -> list[str]:
    data = bytes.fromhex(value)
    lines = []
    for offset in range(0, len(data), 16):
        chunk = data[offset:offset + 16]
        hexadecimal = ' '.join(f'{byte:02X}' for byte in chunk)
        ascii_text = ''.join(chr(byte) if 32 <= byte <= 126 else '.' for byte in chunk)
        lines.append(f'{offset:08X}  {hexadecimal:<47}  |{ascii_text}|')
    return lines


def save_pdf(path: str, report: dict, *, include_packet_evidence: bool = True) -> None:
    styles = getSampleStyleSheet()
    styles['Title'].textColor = colors.HexColor('#075c73')
    styles['Title'].alignment = TA_CENTER
    styles['Heading1'].textColor = colors.HexColor('#075c73')
    styles['Heading1'].spaceBefore = 5
    styles['Heading1'].spaceAfter = 4
    styles['Heading2'].spaceBefore = 3
    styles['Heading2'].spaceAfter = 2
    styles.add(ParagraphStyle(name='Compact', parent=styles['BodyText'], fontSize=9.5,
                              leading=12, spaceAfter=1))
    styles.add(ParagraphStyle(name='Small', parent=styles['BodyText'], fontSize=9.5,
                              leading=12, spaceAfter=0))
    styles.add(ParagraphStyle(name='SmallBold', parent=styles['BodyText'], fontName='Helvetica-Bold',
                              fontSize=9.5, leading=12, spaceAfter=0))
    styles.add(ParagraphStyle(name='PacketHex', parent=styles['Code'], fontName='Courier',
                              fontSize=9.5, leading=12, spaceAfter=0))
    styles.add(ParagraphStyle(name='TableHeader', parent=styles['BodyText'], fontName='Helvetica-Bold',
                              textColor=colors.white, fontSize=9.5, leading=12, spaceAfter=0))
    document = SimpleDocTemplate(path, pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm,
                                 topMargin=16 * mm, bottomMargin=18 * mm)
    story = []

    def paragraph(value, style='Compact'):
        content = escape(_value(value)).replace('\n', '<br/>')
        return Paragraph(content or ' ', styles[style])

    def text(value, style='Compact'):
        story.append(paragraph(value, style))

    def heading(value):
        text(value, 'Heading1')

    def compact_table(data, widths, statuses=None):
        table = Table(data, colWidths=widths, repeatRows=1, hAlign='LEFT')
        commands = [
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#075c73')),
            ('GRID', (0, 0), (-1, -1), 0.35, colors.HexColor('#cbd5da')),
            ('VALIGN', (0, 0), (-1, -1), 'TOP'),
            ('LEFTPADDING', (0, 0), (-1, -1), 4),
            ('RIGHTPADDING', (0, 0), (-1, -1), 4),
            ('TOPPADDING', (0, 0), (-1, -1), 3),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 3),
        ]
        for row in range(1, len(data)):
            commands.append(('BACKGROUND', (0, row), (-1, row),
                             colors.white if row % 2 else colors.HexColor('#f2f6f7')))
        status_styles = {
            'observed': ('#e4f2e9', '#245b39'),
            'recorded': ('#e5f1f8', '#075c73'),
            'protocol_anomaly': ('#fbe5e5', '#8f1d1d'),
            'inconclusive': ('#fff1d6', '#805000'),
            'unsupported': ('#fff1d6', '#805000'),
            'access_denied': ('#fff1d6', '#805000'),
            'not_run': ('#edf0f2', '#505d64'),
            'policy_violation': ('#fbe5e5', '#8f1d1d'),
            'matches_expectation': ('#e4f2e9', '#245b39'),
            'needs_review': ('#fff1d6', '#805000'),
            'not_assessed': ('#edf0f2', '#505d64'),
        }
        for row, status in (statuses or {}).items():
            fill, foreground = status_styles.get(status, status_styles['not_run'])
            commands.extend((
                ('BACKGROUND', (0, row), (-1, row), colors.HexColor(fill)),
                ('TEXTCOLOR', (1, row), (1, row), colors.HexColor(foreground)),
            ))
        table.setStyle(TableStyle(commands))
        return table

    def key_value_table(rows, widths):
        data = [[paragraph(label, 'SmallBold'), paragraph(value, 'Small'),
                 paragraph(label2, 'SmallBold'), paragraph(value2, 'Small')]
                for label, value, label2, value2 in rows]
        table = Table(data, colWidths=widths, hAlign='LEFT')
        table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (0, -1), colors.HexColor('#e8eff2')),
            ('BACKGROUND', (2, 0), (2, -1), colors.HexColor('#e8eff2')),
            ('GRID', (0, 0), (-1, -1), 0.35, colors.HexColor('#cbd5da')),
            ('VALIGN', (0, 0), (-1, -1), 'TOP'),
            ('LEFTPADDING', (0, 0), (-1, -1), 4),
            ('RIGHTPADDING', (0, 0), (-1, -1), 4),
            ('TOPPADDING', (0, 0), (-1, -1), 3),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 3),
        ]))
        return table

    def abbreviated_table(abbreviations):
        rows = [[paragraph('Abbreviation', 'TableHeader'), paragraph('Meaning', 'TableHeader'),
                 paragraph('Abbreviation', 'TableHeader'), paragraph('Meaning', 'TableHeader')]]
        for index in range(0, len(abbreviations), 2):
            first = abbreviations[index]
            second = abbreviations[index + 1] if index + 1 < len(abbreviations) else ('', '')
            rows.append([paragraph(first[0], 'SmallBold'), paragraph(first[1], 'Small'),
                         paragraph(second[0], 'SmallBold'), paragraph(second[1], 'Small')])
        table = Table(rows, colWidths=[document.width * 0.14, document.width * 0.36,
                                       document.width * 0.14, document.width * 0.36],
                      repeatRows=1, hAlign='LEFT')
        commands = [
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#075c73')),
            ('GRID', (0, 0), (-1, -1), 0.35, colors.HexColor('#cbd5da')),
            ('VALIGN', (0, 0), (-1, -1), 'TOP'),
            ('LEFTPADDING', (0, 0), (-1, -1), 3),
            ('RIGHTPADDING', (0, 0), (-1, -1), 3),
            ('TOPPADDING', (0, 0), (-1, -1), 2),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 2),
        ]
        for row in range(1, len(rows)):
            commands.append(('BACKGROUND', (0, row), (-1, row),
                             colors.white if row % 2 else colors.HexColor('#f2f6f7')))
        table.setStyle(TableStyle(commands))
        return table

    text('EtherNet/IP Assessment Report', 'Title')
    text('Results describe the specific checks performed, not overall device security. '
         'Unsupported characters are shown as Unicode escapes.')
    scope = report['scope']
    run = report['live_test_run']
    heading('Run summary')
    selected_cases = []
    if run:
        selected_cases = (run.get('selected_cases') or
                          ([run['selected_case']] if run.get('selected_case') else []))
    if not selected_cases:
        selection = ('Default baseline' if run and run.get('suite') == 'bounded-identity-baseline-v1' else
                     'All tests in this suite' if run else 'No live test suite')
    elif len(selected_cases) <= 4:
        selection = ', '.join(selected_cases)
    else:
        selection = f'{len(selected_cases)} selected tests'
    summary_rows = [
        ('Target', scope['target'], 'Mode', scope['mode']),
        ('Operator / scope', scope['operator_and_scope'], 'Outcome', scope['outcome']),
        ('Transport', scope['transport'], 'Tests', selection),
        ('Started (UTC)', run.get('started_at_utc') if run else scope.get('observed_at_utc'),
         'Completed (UTC)', run.get('completed_at_utc') if run else scope.get('completed_at_utc')),
        ('Duration', f"{run.get('elapsed_ms')} ms" if run else 'Not available', '', ''),
    ]
    story.append(key_value_table(summary_rows, [document.width * 0.16, document.width * 0.34,
                                                  document.width * 0.16, document.width * 0.34]))
    if run and run.get('stop_reason') and run['stop_reason'] not in scope['outcome']:
        text(f"Stop reason: {run['stop_reason']}")
    if run and run['suite'] == 'bounded-identity-write-denial-v1':
        text('LIVE WRITE-DENIAL CHECKS - operator attested isolated bench and separate write authorization. '
             'Only existing Identity values are sent back. No process or arbitrary configuration writes.')
        if run['device_state_unverified']:
            text('WARNING: Post-write metadata state is unverified. Inspect the device; no automatic recovery was attempted.')

    if scope['mode'] == 'sample':
        text('SYNTHETIC SAMPLE DATA - not evidence from a real device.')
    abbreviation_position = len(story)

    device_position = len(story)
    heading('Device details')
    device_rows = []
    for index, identity in enumerate(report['identities'], 1):
        for key, value in identity.items():
            device_rows.append((f'Identity {index} / {key.replace("_", " ")}', value))
    if run and run.get('attribute_values'):
        identity = report['identities'][0] if len(report['identities']) == 1 else {}
        device_rows.extend((f'CIP read / {key.replace("_", " ")}', value)
                           for key, value in run['attribute_values'].items()
                           if key not in identity or identity[key] != value)
    if device_rows:
        rows = []
        for index in range(0, len(device_rows), 2):
            first = device_rows[index]
            second = device_rows[index + 1] if index + 1 < len(device_rows) else ('', '')
            rows.append((first[0], first[1], second[0], second[1]))
        story.append(key_value_table(rows, [document.width * 0.20, document.width * 0.30,
                                             document.width * 0.20, document.width * 0.30]))
    else:
        text('No device identity was obtained.')
    device_story = story[device_position:]
    del story[device_position:]

    heading('Test results')
    if not run:
        text('No live test suite results are available.')
    else:
        if selected_cases:
            included_ids = set(selected_cases) | set(run.get('supporting_cases', []))
            results = [item for item in run['test_results'] if item['id'] in included_ids]
        else:
            results = run['test_results']
        text('PASS: the specific protocol check met its criteria. FAIL: an unexpected protocol result needs '
             'review, not a confirmed vulnerability. OBSERVED: response or action recorded without a pass/fail '
             'criterion. SKIPPED: not run. None establishes overall security.', 'Small')
        test_rows = [[paragraph('Test', 'TableHeader'), paragraph('Result', 'TableHeader'),
                      paragraph('Details', 'TableHeader')]]
        shared_not_run = (run.get('stop_reason') if run.get('stop_reason') and not run.get('exchanges')
                          else None)
        status_rows = {}
        for item in results:
            status = item['status']
            label = _result_label(item)
            details = item['detail']
            if shared_not_run and status == 'not_run' and details == shared_not_run:
                details = 'See run outcome.'
            extra = []
            if 'value' in item:
                extra.append(f"Value: {item['value']}")
            if 'general_status' in item:
                extra.append(f"CIP status: {item['general_status']}")
            if 'encapsulation_status' in item:
                extra.append(f"Encapsulation status: {item['encapsulation_status']}")
            if extra:
                details = f"{details} {'; '.join(extra)}"
            test_rows.append([paragraph(f"{item['id']} - {item['title']}", 'Small'),
                              paragraph(label, 'SmallBold'),
                              paragraph(details, 'Small')])
            status_rows[len(test_rows) - 1] = 'recorded' if label == 'OBSERVED' else status
        story.append(compact_table(test_rows, [document.width * 0.35, document.width * 0.18,
                                               document.width * 0.47], status_rows))
        if run.get('consistency_observations'):
            heading('Identity consistency observations')
            for item in run['consistency_observations']:
                text(f"{item['field']}: {item['list_identity_value']} / {item['cip_value']} "
                     f"- {item['classification']}", 'Small')

    story.extend(device_story)
    policy = report['security_policy']
    if not policy['profile']:
        text('Read-access security expectations were not assessed; no approved access rules were supplied. '
             'Identity reads and successful session registration are not security bugs by themselves.', 'Small')
    else:
        heading('Read-access security policy')
        profile = policy['profile']
        text(f"Profile: {profile['name']} | Policy reference: {profile['policy_reference']}", 'Small')
        text(f"Operator-declared source network: {profile['network_vantage']}", 'Small')
        policy_rows = [[paragraph('Test / expected access', 'TableHeader'),
                        paragraph('Assessment', 'TableHeader'), paragraph('Evidence interpretation', 'TableHeader')]]
        policy_statuses = {}
        for check in policy['checks']:
            if check['expected_access'] == 'unspecified':
                continue
            policy_rows.append([paragraph(f"{check['test_id']} / {check['expected_access']}", 'Small'),
                                paragraph(check['status'].replace('_', ' ').title(), 'SmallBold'),
                                paragraph(check['detail'], 'Small')])
            policy_statuses[len(policy_rows) - 1] = check['status']
        story.append(compact_table(policy_rows, [document.width * 0.22, document.width * 0.24,
                                                document.width * 0.54], policy_statuses))
    if policy['profile']:
        text(policy['limitations'], 'Small')

    cip_security = report.get('cip_security')
    if cip_security:
        heading('CIP Security configuration evidence')
        if not cip_security['evidence']:
            text(cip_security['summary'], 'Small')
        else:
            evidence = cip_security['evidence']
            text(f"Evidence: {evidence['name']} | Reference: {evidence['evidence_reference']}", 'Small')
            text(f"Source: {evidence['source']} | Target: {evidence['target']}", 'Small')
            text(cip_security['summary'], 'Small')
            if cip_security['checks']:
                certificate_rows = [[paragraph('Certificate', 'TableHeader'),
                                     paragraph('Validity', 'TableHeader'),
                                     paragraph('Lifecycle evidence', 'TableHeader')]]
                certificate_statuses = {}
                for check in cip_security['checks']:
                    certificate_rows.append([
                        paragraph(f"{check['subject']}\\nIssuer: {check['issuer']}\\nSHA-256: {check['sha256_fingerprint']}",
                                  'Small'),
                        paragraph(check['status'].replace('_', ' ').title(), 'SmallBold'),
                        paragraph(f"{check['detail']}\\nValid: {check['not_before_utc']} to {check['not_after_utc']}",
                                  'Small'),
                    ])
                    certificate_statuses[len(certificate_rows) - 1] = check['status']
                story.append(compact_table(certificate_rows, [document.width * 0.43,
                                                              document.width * 0.18,
                                                              document.width * 0.39],
                                           certificate_statuses))
        text(cip_security['limitations'], 'Small')

    heading('Observations and developer review candidates')
    if not report['observations'] and not report['developer_review_candidates']:
        text('None recorded. This does not establish that the target is secure.')
    for item in report['observations']:
        text(item['classification'], 'SmallBold')
        text(item['summary'])
        text(item['limits'], 'Small')
    for item in report['developer_review_candidates']:
        text(f"{item.get('test_id', 'Review')} - {item['classification']}", 'SmallBold')
        text(f"Observed: {item.get('actual', 'Not available')}")
        text(f"Next: {item.get('next_action', 'Review evidence and document the outcome.')}", 'Small')

    reviewed = [item for item in report['attack_surface_reviews'] if item['status'] != 'Not assessed']
    if reviewed:
        heading('Attack surface reviews')
        review_rows = [[paragraph('Area', 'TableHeader'), paragraph('Decision', 'TableHeader'),
                        paragraph('Evidence / rationale', 'TableHeader')]]
        for item in reviewed:
            review_rows.append([paragraph(f"{item['identifier']} - {item['title']}", 'Small'),
                                paragraph(item['status'], 'SmallBold'),
                                paragraph(item['evidence'], 'Small')])
        story.append(compact_table(review_rows, [document.width * 0.36, document.width * 0.20,
                                                  document.width * 0.44]))

    if run and run['exchanges']:
        text(f"Packet evidence SHA-256: {run.get('evidence_sha256')}", 'Small')
        text('Digest is not a signature. Packet bytes are sensitive evidence.', 'Small')

    text('A timeout, denial, or skipped test is inconclusive, not proof of security.', 'Small')

    if include_packet_evidence and run and run['exchanges']:
        story.append(PageBreak())
        heading('Packet evidence appendix')
        text('Hex shows the recorded bytes; ASCII shows printable characters only. '
             'A dot represents a non-printable byte. Request bytes may have been attempted but not fully sent.',
             'Small')
        for index, exchange in enumerate(run['exchanges']):
            related = [item['id'] for item in run['test_results'] if index in item.get('exchange_indices', [])]
            tests = ', '.join(related) if related else 'Session/support'
            endpoint = exchange.get('destination') or '44818'
            text(f"Exchange {index} - {tests} - {exchange.get('transport', 'TCP')} {endpoint} - "
                 f"{exchange.get('command', 'Unknown command')} - "
                 f"{exchange.get('elapsed_ms', 'n/a')} ms", 'SmallBold')
            text(f"UTC: {exchange.get('timestamp_utc', 'Not available')} | "
                 f"Error: {exchange.get('error') or 'None'}", 'Small')
            for key in ('request_hex', 'response_hex'):
                value = exchange.get(key)
                if value:
                    label = 'Request (sent or attempted)' if key == 'request_hex' else 'Response received'
                    text(f'{label} ({len(bytes.fromhex(value))} bytes) - offset / hex / ASCII:', 'Small')
                    for line in _hex_ascii_lines(value):
                        story.append(Preformatted(line, styles['PacketHex']))
                elif key == 'response_hex':
                    text('Response: ' + ('No response expected.' if exchange.get('response_expected') is False
                                         else 'No response bytes recorded.'), 'Small')
            story.append(Spacer(1, 2))

    def plain_text(items):
        pieces = []
        for item in items:
            if isinstance(item, Table):
                pieces.append(plain_text(item._cellvalues))
            elif isinstance(item, (list, tuple)):
                pieces.append(plain_text(item))
            elif isinstance(item, Paragraph):
                pieces.append(item.getPlainText())
        return '\n'.join(pieces)

    content = plain_text(story)
    used = [(term, meaning) for term, meaning in ABBREVIATIONS
            if re.search(r'(?<![A-Za-z0-9])' + re.escape(term) + r'(?![A-Za-z0-9])', content)]
    if used:
        story[abbreviation_position:abbreviation_position] = [
            paragraph('Abbreviations', 'Heading1'), abbreviated_table(used), Spacer(1, 4)]

    document.build(story, onFirstPage=_footer, onLaterPages=_footer)


def save_write_simulation_pdf(path: str, simulation: dict) -> None:
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(name='SimulationCell', parent=styles['BodyText'], fontSize=8, leading=10))
    document = SimpleDocTemplate(path, pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm,
                                 topMargin=16 * mm, bottomMargin=18 * mm)

    def paragraph(value):
        return Paragraph(escape(_value(value)), styles['SimulationCell'])

    story = [
        Paragraph('Offline Write-Test Simulation', styles['Title']),
        paragraph(simulation['notice']), Spacer(1, 8),
        paragraph(simulation['scope']),
        paragraph(f"Started (UTC): {simulation['started_at_utc']}"),
        paragraph(f"Completed (UTC): {simulation['completed_at_utc']}"),
        paragraph('All operations below are simulated memory changes, not real-device security findings.'),
        Spacer(1, 8),
    ]
    rows = [[paragraph('Scenario'), paragraph('Simulation result'), paragraph('Value / restoration')]]
    for result in simulation['results']:
        rows.append([
            paragraph(f"{result['id']} - {result['title']}"),
            paragraph(f"Expected access: {result['expected_access']}; result: {result['outcome']}"),
            paragraph(f"Original: {result['original_value']}; requested: {result['test_value']}; "
                      f"read-back: {result['observed_value']}; final: {result['final_value']}; "
                      f"restoration: {result['restoration']}"),
        ])
    table = Table(rows, colWidths=[document.width * 0.35, document.width * 0.30,
                                   document.width * 0.35], repeatRows=1, hAlign='LEFT')
    commands = [('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#dceaf0')),
                ('GRID', (0, 0), (-1, -1), 0.35, colors.HexColor('#cbd5da')),
                ('VALIGN', (0, 0), (-1, -1), 'TOP'),
                ('TOPPADDING', (0, 0), (-1, -1), 5),
                ('BOTTOMPADDING', (0, 0), (-1, -1), 5)]
    for row, result in enumerate(simulation['results'], 1):
        commands.append(('BACKGROUND', (0, row), (-1, row), colors.HexColor(
            '#e4f2e9' if result['outcome'] == 'matches_expectation' else '#fbe5e5')))
    table.setStyle(TableStyle(commands))
    story.append(table)
    for result in simulation['results']:
        story.append(Paragraph(result['id'], styles['Heading2']))
        story.extend(paragraph(step) for step in result['trace'])

    def footer(canvas, doc):
        _footer(canvas, doc)
        canvas.saveState()
        canvas.setFont('Helvetica-Bold', 8)
        canvas.drawString(18 * mm, 12 * mm, 'SYNTHETIC ONLY - NO DEVICE TESTED')
        canvas.restoreState()

    document.build(story, onFirstPage=footer, onLaterPages=footer)
