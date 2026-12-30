import json
import tempfile
import unittest
from pathlib import Path
import re
from unittest.mock import MagicMock, patch

from reportlab.platypus import Preformatted, Table

from modules.discovery import Identity, parse_identity_payload
from modules.policy import SecurityProfile
from modules.security import REVIEW_STATUSES, SURFACES, SecurityAssessment
from reports.report import ReportGenerator
from test_discovery import identity_payload


def story_text(elements):
    parts = []
    for element in elements:
        if isinstance(element, Table):
            for row in element._cellvalues:
                parts.extend(story_text(row).splitlines())
        elif isinstance(element, (list, tuple)):
            parts.extend(story_text(element).splitlines())
        elif isinstance(element, Preformatted):
            parts.extend(element.lines)
        elif hasattr(element, 'getPlainText'):
            parts.append(element.getPlainText())
    return '\n'.join(parts)


class SecurityTests(unittest.TestCase):
    def test_simulation_pdf_is_explicitly_synthetic_and_contains_restore_failure(self):
        from modules.write_simulation import run_write_simulation

        simulation = run_write_simulation()
        generator = ReportGenerator()
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'simulation.pdf'
            generator.save_write_simulation(str(path), simulation)
            self.assertTrue(path.read_bytes().startswith(b'%PDF-'))
        with patch('reports.pdf.SimpleDocTemplate') as document:
            generator.save_write_simulation('simulation.pdf', simulation)
        content = story_text(document.return_value.build.call_args.args[0])
        self.assertIn('SYNTHETIC SIMULATION ONLY', content)
        self.assertIn('restoration_failed', content)
        self.assertIn('Simulated restoration was denied', content)
        with self.assertRaisesRegex(ValueError, 'synthetic'):
            generator.save_write_simulation('simulation.pdf', {'mode': 'live', 'synthetic': False})

    def test_catalog_unique_and_unassessed(self):
        catalog = SecurityAssessment().catalog()
        self.assertEqual(len({entry['identifier'] for entry in catalog}), len(SURFACES))
        self.assertTrue(all(entry['status'] == 'Not assessed' for entry in catalog))
        self.assertGreaterEqual(len(catalog), 14)

    def test_review_requires_evidence(self):
        assessment = SecurityAssessment()
        for status in REVIEW_STATUSES[1:]:
            with self.subTest(status=status), self.assertRaises(ValueError):
                assessment.record_review('EIP-01', status, ' ')
        for identifier, status in (('invalid', 'Not assessed'), ('EIP-01', 'Secure')):
            with self.assertRaises(ValueError):
                assessment.record_review(identifier, status, 'Notes')
        with self.assertRaises(ValueError):
            assessment.record_review('EIP-01', 'Needs review', 'x' * 10001)
        assessment.record_review('EIP-01', 'Needs review', 'ACL review pending')
        self.assertEqual(assessment.catalog()[0]['evidence'], 'ACL review pending')

    def test_observations_do_not_claim_vulnerability(self):
        assessment = SecurityAssessment()
        self.assertEqual(assessment.observations([]), [])
        result = assessment.observations(parse_identity_payload(identity_payload()))
        self.assertIn('not a confirmed vulnerability', result[0]['classification'])
        self.assertIn('Does not establish', result[0]['limits'])
        self.assertEqual(assessment.catalog()[0]['status'], 'Not assessed')

    def test_pdf_and_json_reports_and_sample_label(self):
        generator = ReportGenerator()
        report = generator.build('192.0.2.10', 'Lab / ticket 123', False, 'sample',
                                 'Synthetic data', parse_identity_payload(identity_payload()),
                                 SecurityAssessment())
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'report.pdf'
            generator.save(str(path), report)
            self.assertTrue(path.read_bytes().startswith(b'%PDF-'))
        with patch('reports.pdf.SimpleDocTemplate') as document:
            generator.save('report.pdf', report, include_packet_evidence=False)
        story = document.return_value.build.call_args.args[0]
        content = story_text(story)
        self.assertIn('SYNTHETIC SAMPLE DATA', content)
        self.assertIn('Lab PLC', content)
        self.assertIn('No live test suite', content)
        self.assertNotIn('ETH-ENUM-001', content)
        self.assertNotIn('ETH-LOG-004', content)
        self.assertNotIn('Full workbook mapping', content)
        self.assertIn('Abbreviations', content)
        self.assertIn('Common Industrial Protocol', content)
        self.assertLess(content.index('Run summary'), content.index('Abbreviations'))
        self.assertNotIn('Attack surface reviews', content)
        self.assertNotIn('Electronic Data Sheet', content)
        self.assertEqual(report['scope']['mode'], 'sample')
        self.assertFalse(report['scope']['authorization_attested'])
        self.assertEqual(len(report['attack_surface_reviews']), len(SURFACES))

    def test_pdf_suite_contains_times_results_and_packet_evidence(self):
        from modules.live_tests import LiveTestRunner
        from test_live_tests import DeviceSocket

        with patch('core.connection.socket.create_connection', return_value=DeviceSocket()), patch(
            'threading.Event.wait', return_value=False
        ):
            run = LiveTestRunner().run('192.0.2.10', 'Lab / ticket', True, case_id='CIP-01')
        generator = ReportGenerator()
        report = generator.build('192.0.2.10', 'Lab / ticket', True, 'live', run['outcome'],
                                 [], SecurityAssessment(), run['started_at_utc'], live_run=run,
                                 profile=SecurityProfile('Lab access policy', '192.0.2.10', 'Approved test requirement',
                                                         'Isolated VLAN', {'CIP-01': 'deny'}))
        with patch('reports.pdf.SimpleDocTemplate') as document:
            generator.save('report.pdf', report, include_packet_evidence=False)
        story = document.return_value.build.call_args.args[0]
        content = story_text(story)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'live-report.pdf'
            generator.save(str(path), report)
            page_count = len(re.findall(rb'/Type /Page\b', path.read_bytes()))
        self.assertLessEqual(page_count, 6)
        self.assertIn(run['started_at_utc'], content)
        self.assertIn(run['completed_at_utc'], content)
        self.assertIn('CIP-01 - Identity instance 1 / vendor_id', content)
        self.assertIn('PASS', content)
        self.assertIn('OBSERVED', content)
        self.assertNotIn('Reproduction', content)
        self.assertNotIn('CIP-02 - Identity instance 1 / device_type', content)
        self.assertNotIn('ETH-ENUM-001', content)
        self.assertNotIn('Full workbook mapping', content)
        self.assertIn(run['evidence_sha256'], content)
        self.assertNotIn(run['exchanges'][0]['request_hex'], content)
        with patch('reports.pdf.SimpleDocTemplate') as document:
            generator.save('report.pdf', report, include_packet_evidence=True)
        evidence_story = document.return_value.build.call_args.args[0]
        evidence_content = story_text(evidence_story)
        self.assertIn('Packet evidence appendix', evidence_content)
        self.assertIn('offset / hex / ASCII', evidence_content)
        self.assertIn('No response expected.', evidence_content)
        self.assertIn('ENIP-04', evidence_content)
        self.assertIn(' '.join(run['exchanges'][0]['request_hex'][i:i + 2].upper()
                               for i in range(0, 32, 2)), evidence_content)
        self.assertTrue(all(part.style.fontSize >= 9.5 for part in evidence_story
                            if isinstance(part, Preformatted)))
        self.assertIn('Policy Violation', content)
        self.assertIn('Approved test requirement', content)
        self.assertIn('Isolated VLAN', content)
        self.assertIn('not a confirmed device vulnerability', content)

    def test_udp_report_identifies_transport_and_packet_endpoint(self):
        from modules.discovery import HEADER, LIST_IDENTITY
        from modules.live_tests import LiveTestRunner

        payload = identity_payload()
        response = HEADER.pack(LIST_IDENTITY, len(payload), 0, 0, bytes(8), 0) + payload
        datagram = MagicMock()
        datagram.recvfrom.return_value = (response, ('192.0.2.10', 44818))
        with patch('modules.discovery.socket.socket', return_value=datagram):
            run = LiveTestRunner().run('192.0.2.10', 'Lab / ticket', True, case_id='ENIP-06')
        report = ReportGenerator().build(
            '192.0.2.10', 'Lab / ticket', True, 'live', run['outcome'],
            [Identity(**item) for item in run['identities']], SecurityAssessment(),
            run['started_at_utc'], live_run=run,
        )
        self.assertEqual(report['scope']['transport'], 'UDP 44818')
        self.assertEqual(report['scope']['request'], 'Single-target UDP ListIdentity (0x0063)')
        with patch('reports.pdf.SimpleDocTemplate') as document:
            ReportGenerator().save('report.pdf', report, include_packet_evidence=True)
        content = story_text(document.return_value.build.call_args.args[0])
        self.assertIn('UDP 192.0.2.10:44818', content)
        self.assertIn('ENIP-06', content)
        self.assertIn('offset / hex / ASCII', content)

    def test_cip_security_evidence_is_in_report_and_pdf(self):
        from modules.cip_security import CIPSecurityEvidence

        evidence = CIPSecurityEvidence(
            name='Lab CIP Security', target='192.0.2.10',
            evidence_reference='OT-123', source='Approved configuration export',
            mode='enabled', secure_transports=('TLS', 'DTLS'),
            legacy_plaintext='denied', peer_identity_mapping='verified',
            certificate_trust='managed', certificate_lifecycle='managed',
            certificates=(),
        )
        report = ReportGenerator().build(
            '192.0.2.10', 'Lab', True, 'manual', 'Manual review',
            [], SecurityAssessment(), cip_security=evidence,
        )
        self.assertIn('CIP Security evidence', report['cip_security']['summary'])
        self.assertEqual(report['cip_security']['evidence']['evidence_reference'], 'OT-123')
        with patch('reports.pdf.SimpleDocTemplate') as document:
            ReportGenerator().save('report.pdf', report)
        content = story_text(document.return_value.build.call_args.args[0])
        self.assertIn('CIP Security configuration evidence', content)
        self.assertIn('OT-123', content)
        self.assertIn('legacy plaintext', content)

    def test_pdf_shows_encapsulation_status_for_negative_case(self):
        from modules.fuzz_tests import FuzzTestRunner
        from test_protocol import SimulatedSocket

        with patch('core.connection.socket.create_connection', return_value=SimulatedSocket()), patch(
            'threading.Event.wait', return_value=False
        ):
            run = FuzzTestRunner().run('192.0.2.10', 'Lab', True, fuzz_authorized=True, case_id='FUZ-05')
        generator = ReportGenerator()
        report = generator.build('192.0.2.10', 'Lab', True, 'live', run['outcome'], [],
                                 SecurityAssessment(), run['started_at_utc'], live_run=run)
        with patch('reports.pdf.SimpleDocTemplate') as document:
            generator.save('report.pdf', report, include_packet_evidence=False)
        content = story_text(document.return_value.build.call_args.args[0])
        self.assertIn('FUZ-05', content)
        self.assertIn('Encapsulation status: 0x00000000', content)

    def test_report_rejects_unsupported_extension(self):
        with self.assertRaisesRegex(ValueError, 'pdf or .json extension'):
            ReportGenerator().save('report.txt', {})

    def test_connection_failure_is_not_repeated_for_every_test(self):
        from modules.live_tests import LiveTestRunner

        with patch('core.connection.socket.create_connection', side_effect=TimeoutError('timed out')):
            run = LiveTestRunner().run('192.0.2.10', 'Lab / ticket', True)
        report = ReportGenerator().build('192.0.2.10', 'Lab / ticket', True, 'live',
                                         f"Live suite incomplete | {run['stop_reason']}",
                                         [], SecurityAssessment(), run['started_at_utc'], live_run=run)
        with patch('reports.pdf.SimpleDocTemplate') as document:
            ReportGenerator().save('report.pdf', report)
        content = story_text(document.return_value.build.call_args.args[0])
        self.assertEqual(content.count(run['stop_reason']), 1)
        self.assertIn('ENIP-01', content)
        self.assertIn('CIP-07', content)
        self.assertIn('SKIPPED', content)
        self.assertNotIn('Packet evidence appendix', content)

    def test_hex_ascii_and_limited_result_classifications(self):
        from reports.pdf import _hex_ascii_lines, _result_label

        self.assertEqual(_hex_ascii_lines('00413c3e267f')[0],
                         '00000000  00 41 3C 3E 26 7F                                |.A<>&.|')
        self.assertTrue(_hex_ascii_lines('00' * 17)[1].startswith('00000010'))
        cases = [
            ({'id': 'CIP-01', 'status': 'observed'}, 'PASS'),
            ({'id': 'ENIP-06', 'status': 'observed'}, 'PASS'),
            ({'id': 'ENIP-05', 'status': 'observed'}, 'OBSERVED'),
            ({'id': 'FUZ-01', 'status': 'observed'}, 'OBSERVED'),
            ({'id': 'WRITE-01', 'status': 'observed', 'write_attempted': True,
              'readback_verified': True}, 'PASS'),
            ({'id': 'WRITE-01', 'status': 'observed'}, 'OBSERVED'),
            ({'id': 'CIP-01', 'status': 'protocol_anomaly'}, 'FAIL'),
            ({'id': 'CIP-01', 'status': 'not_run'}, 'SKIPPED'),
            ({'id': 'CIP-01', 'status': 'access_denied'}, 'ACCESS DENIED'),
            ({'id': 'CIP-01', 'status': 'inconclusive'}, 'INCONCLUSIVE'),
        ]
        for item, expected in cases:
            with self.subTest(item=item):
                self.assertEqual(_result_label(item), expected)

    def test_pdf_preserves_unsupported_unicode_as_escaped_text(self):
        report = ReportGenerator().build('192.0.2.10', 'Lab \u0915 / ticket', False, 'sample',
                                         'Synthetic data', [], SecurityAssessment())
        with patch('reports.pdf.SimpleDocTemplate') as document:
            ReportGenerator().save('report.pdf', report)
        story = document.return_value.build.call_args.args[0]
        content = story_text(story)
        self.assertIn(r'Lab \u0915 / ticket', content)
        self.assertIn('Unicode escapes', content)

    def test_report_scope_validation(self):
        for target, operator, authorized, mode in (
            ('example.com', 'Lab', True, 'live'),
            ('192.0.2.10', '', True, 'live'),
            ('192.0.2.10', 'Lab', False, 'live'),
            ('192.0.2.10', 'Lab', True, 'invalid'),
        ):
            with self.subTest(mode=mode, target=target), self.assertRaises(ValueError):
                ReportGenerator().build(target, operator, authorized, mode, 'test', [], SecurityAssessment())

    def test_suite_evidence_cannot_be_relabelled(self):
        run = {'target': '192.0.2.10', 'operator': 'Lab', 'authorization_attested': True}
        for target, operator, mode in (('192.0.2.11', 'Lab', 'live'),
                                       ('192.0.2.10', 'Other ticket', 'live'),
                                       ('192.0.2.10', 'Lab', 'sample')):
            with self.assertRaisesRegex(ValueError, 'match'):
                ReportGenerator().build(target, operator, True, mode, 'Test', [], SecurityAssessment(), live_run=run)

    def test_pdf_colours_expired_certificates_and_breaks_lines(self):
        from modules.cip_security import CertificateEvidence, CIPSecurityEvidence
        from reports import pdf

        certificates = tuple(CertificateEvidence(f'CN={name}', 'CN=ca', 'AB', start, end) for name, start, end in (
            ('expired', '2020-01-01T00:00:00Z', '2021-01-01T00:00:00Z'),
            ('valid', '2020-01-01T00:00:00Z', '2999-01-01T00:00:00Z')))
        evidence = CIPSecurityEvidence(
            name='Lab', target='192.0.2.10', evidence_reference='OT-123', source='Export', mode='enabled',
            secure_transports=('TLS',), legacy_plaintext='denied', peer_identity_mapping='verified',
            certificate_trust='managed', certificate_lifecycle='managed', certificates=certificates)
        report = ReportGenerator().build('192.0.2.10', 'Lab', True, 'manual', 'Manual review', [],
                                         SecurityAssessment(), cip_security=evidence)
        self.assertIn('--cip-security-evidence', report['reproduction']['prerequisites'])
        with patch('reports.pdf.SimpleDocTemplate') as document, patch(
                'reports.pdf.TableStyle', side_effect=pdf.TableStyle) as style:
            ReportGenerator().save('report.pdf', report)
        self.assertNotIn('\\nIssuer', story_text(document.return_value.build.call_args.args[0]))
        fills = {command[3].hexval() for call in style.call_args_list for command in call.args[0]
                 if command[0] == 'BACKGROUND'}
        self.assertLessEqual({'0xa02121', '0x17643b'}, fills)

    def test_pdf_leads_with_overall_result_and_actions(self):
        from modules.live_tests import LiveTestRunner
        from test_live_tests import DeviceSocket

        with patch('core.connection.socket.create_connection', return_value=DeviceSocket()), patch(
            'threading.Event.wait', return_value=False
        ):
            run = LiveTestRunner().run('192.0.2.10', 'Lab', True)

        def content(**changes):
            report = ReportGenerator().build('192.0.2.10', 'Lab', True, 'live', 'Test', [], SecurityAssessment(),
                                             live_run={**run, **changes})
            with patch('reports.pdf.SimpleDocTemplate') as document:
                ReportGenerator().save('report.pdf', report)
            return story_text(document.return_value.build.call_args.args[0])

        def with_status(status):
            return [{**item, 'status': status} if item['id'] == 'CIP-01' else item for item in run['test_results']]

        text = content()
        order = [text.index(name) for name in (
            'Overall result: PASS', 'Run summary', 'Checks at a glance', 'Action required', 'Device details',
            'Detailed evidence', 'Packet evidence appendix', 'Appendix: result meanings', 'Abbreviations')]
        self.assertEqual(order, sorted(order))
        self.assertIn('does not establish that the device is secure', text)
        self.assertIn('No item needing action', text)
        for changes, expected in (
            ({'test_results': with_status('protocol_anomaly')}, 'FAIL'),
            ({'test_results': with_status('inconclusive')}, 'INCONCLUSIVE'),
            ({'test_results': with_status('access_denied')}, 'COMPLETED'),
            ({'test_results': with_status('unsupported')}, 'PASS'),
            ({'outcome': 'cancelled'}, 'CANCELLED'),
            ({'outcome': 'incomplete'}, 'INCOMPLETE'),
        ):
            with self.subTest(expected=expected, changes=changes.keys()):
                self.assertIn(f'Overall result: {expected}\n', content(**changes))
        self.assertIn('not a confirmed vulnerability', content(test_results=with_status('protocol_anomaly')))

    def test_pdf_accepts_very_long_review_notes(self):
        assessment = SecurityAssessment()
        assessment.record_review('EIP-01', REVIEW_STATUSES[1], 'long note ' * 800 + 'line\n' * 300 + 'END OF NOTE')
        report = ReportGenerator().build('192.0.2.10', 'Lab', True, 'manual', 'Manual review', [], assessment)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'report.pdf'
            ReportGenerator().save(str(path), report)
            self.assertGreater(path.stat().st_size, 1000)


if __name__ == '__main__':
    unittest.main()