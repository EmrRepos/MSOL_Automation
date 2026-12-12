import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import MagicMock, patch

from main import main
from modules.discovery import HEADER, parse_identity_payload
from test_discovery import identity_payload


class CLITests(unittest.TestCase):
    def test_selected_negative_case_requires_fuzz_authorization_and_reports_evidence(self):
        from test_protocol import SimulatedSocket

        args = ['fuzz', '192.0.2.10', '--authorized', '--operator', 'Lab', '--case', 'FUZ-08']
        with redirect_stderr(io.StringIO()), patch('core.connection.socket.create_connection') as connect:
            with self.assertRaises(SystemExit):
                main(args)
            connect.assert_not_called()
        device = SimulatedSocket()
        output = io.StringIO()
        with redirect_stdout(output), patch('core.connection.socket.create_connection', return_value=device), \
                patch('threading.Event.wait', return_value=False):
            self.assertEqual(main([*args, '--fuzz-authorized']), 0)
        run = json.loads(output.getvalue())['live_test_run']
        self.assertEqual(run['selected_case'], 'FUZ-08')
        self.assertEqual(device.commands, [0x65, 0x66, 0x6F])
        self.assertTrue(run['exchanges'][-1]['request_hex'])

    def test_live_write_cli_requires_separate_approval_and_isolation(self):
        from test_write_tests import WriteSocket

        base = ['write-test', '192.0.2.10', '--authorized', '--operator', 'Isolated lab / ticket']
        for extra in ([], ['--write-authorized'], ['--isolated-lab']):
            with self.subTest(extra=extra), redirect_stderr(io.StringIO()), \
                    patch('core.connection.socket.create_connection') as connect:
                with self.assertRaises(SystemExit):
                    main([*base, *extra])
                connect.assert_not_called()
        output = io.StringIO()
        with redirect_stdout(output), patch('core.connection.socket.create_connection', return_value=WriteSocket()), \
                patch('threading.Event.wait', return_value=False):
            self.assertEqual(main([*base, '--write-authorized', '--isolated-lab']), 0)
        run = json.loads(output.getvalue())['live_test_run']
        self.assertEqual(run['suite'], 'bounded-identity-write-denial-v1')
        self.assertTrue(run['write_authorization_attested'])

    def test_write_simulation_is_offline_and_rejects_live_targets(self):
        output = io.StringIO()
        with redirect_stdout(output), patch('socket.socket') as socket, \
                patch('socket.create_connection') as connect:
            self.assertEqual(main(['simulate-write']), 0)
        socket.assert_not_called()
        connect.assert_not_called()
        self.assertEqual(json.loads(output.getvalue())['mode'], 'offline_write_simulation')
        for extra in (['192.0.2.10'], ['--authorized'], ['--fuzz-authorized'], ['--case', 'CIP-01']):
            with self.subTest(extra=extra), redirect_stderr(io.StringIO()), \
                    patch('main.run_write_simulation') as simulate:
                with self.assertRaises(SystemExit):
                    main(['simulate-write', *extra])
                simulate.assert_not_called()
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'simulation.json'
            with redirect_stdout(io.StringIO()), patch('socket.create_connection') as connect:
                self.assertEqual(main(['simulate-write', '--output', str(path)]), 0)
            connect.assert_not_called()
            self.assertTrue(json.loads(path.read_text(encoding='utf-8'))['synthetic'])

    def test_policy_is_checked_before_network_and_does_not_add_requests(self):
        from test_live_tests import DeviceSocket

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'policy.json'
            profile = {'name': 'Lab', 'target': '192.0.2.10', 'policy_reference': 'Lab policy',
                       'network_vantage': 'Test VLAN', 'read_access': {'CIP-01': 'deny'}}
            path.write_text(json.dumps(profile), encoding='utf-8')
            arguments = ['test', '192.0.2.10', '--authorized', '--operator', 'Lab',
                         '--case', 'CIP-01', '--profile', str(path)]
            device = DeviceSocket()
            output = io.StringIO()
            with redirect_stdout(output), patch('core.connection.socket.create_connection', return_value=device), \
                    patch('threading.Event.wait', return_value=False):
                self.assertEqual(main(arguments), 0)
            self.assertEqual(device.commands, [0x65, 0x6F, 0x66])
            self.assertEqual(json.loads(output.getvalue())['security_policy']['policy_violation_count'], 1)
            profile['target'] = '192.0.2.11'
            path.write_text(json.dumps(profile), encoding='utf-8')
            with redirect_stderr(io.StringIO()), patch('core.connection.socket.create_connection') as connect:
                with self.assertRaises(SystemExit):
                    main(arguments)
                connect.assert_not_called()
            with redirect_stderr(io.StringIO()), patch('core.connection.socket.create_connection') as connect:
                with self.assertRaises(SystemExit):
                    main(['fuzz', '192.0.2.10', '--authorized', '--fuzz-authorized',
                          '--operator', 'Lab', '--profile', str(path)])
                connect.assert_not_called()

    def test_catalog_is_offline(self):
        output = io.StringIO()
        with redirect_stdout(output), patch('main.Discovery.discover') as discover:
            self.assertEqual(main(['assess']), 0)
            discover.assert_not_called()
        self.assertEqual(json.loads(output.getvalue())[0]['identifier'], 'EIP-01')

    def test_missing_authorization_prevents_probe(self):
        with redirect_stderr(io.StringIO()), patch('main.Discovery.discover') as discover:
            with self.assertRaises(SystemExit) as error:
                main(['discover', '192.0.2.10'])
            self.assertEqual(error.exception.code, 2)
            discover.assert_not_called()

    def test_default_command_launches_ui(self):
        with patch('ui.launch') as launch:
            self.assertEqual(main([]), 0)
            launch.assert_called_once()

    def test_cip_security_evidence_cli_is_offline_and_scoped(self):
        data = {
            'name': 'Lab CIP Security', 'target': '192.0.2.10',
            'evidence_reference': 'OT-123', 'source': 'Approved config export',
            'mode': 'enabled', 'secure_transports': ['TLS'],
            'legacy_plaintext': 'denied', 'peer_identity_mapping': 'verified',
            'certificate_trust': 'managed', 'certificate_lifecycle': 'managed',
            'certificates': [],
        }
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'cip.json'
            path.write_text(json.dumps(data), encoding='utf-8')
            output = io.StringIO()
            with redirect_stdout(output), patch('main.Discovery.discover', return_value=[]):
                code = main(['discover', '192.0.2.10', '--authorized', '--operator', 'Lab',
                             '--cip-security-evidence', str(path)])
            self.assertEqual(code, 0)
            report = json.loads(output.getvalue())
            self.assertEqual(report['cip_security']['evidence']['evidence_reference'], 'OT-123')
            data['target'] = '192.0.2.11'
            path.write_text(json.dumps(data), encoding='utf-8')
            with redirect_stderr(io.StringIO()), patch('main.Discovery.discover') as discover:
                with self.assertRaises(SystemExit):
                    main(['discover', '192.0.2.10', '--authorized', '--operator', 'Lab',
                          '--cip-security-evidence', str(path)])
                discover.assert_not_called()

    def test_discovery_report(self):
        output = io.StringIO()
        with redirect_stdout(output), patch('main.Discovery.discover', return_value=parse_identity_payload(identity_payload())):
            code = main(['discover', '192.0.2.10', '--authorized', '--operator', 'Lab / ticket'])
        self.assertEqual(code, 0)
        report = json.loads(output.getvalue())
        self.assertEqual(report['scope']['mode'], 'live')
        self.assertEqual(report['identities'][0]['product_name'], 'Lab PLC')

    def test_cli_exports_pdf_and_json_and_rejects_unsupported_extension(self):
        with tempfile.TemporaryDirectory() as directory:
            pdf_path = Path(directory) / 'device.pdf'
            output = io.StringIO()
            with redirect_stdout(output), patch(
                'main.Discovery.discover', return_value=parse_identity_payload(identity_payload())
            ):
                code = main(['discover', '192.0.2.10', '--authorized', '--operator', 'Lab / ticket',
                             '--output', str(pdf_path)])
            self.assertEqual(code, 0)
            self.assertTrue(pdf_path.read_bytes().startswith(b'%PDF-'))
            report = json.loads(output.getvalue())
            self.assertIsNotNone(report['scope']['completed_at_utc'])
            json_path = Path(directory) / 'reports' / 'ethernetip' / 'discovery.json'
            with redirect_stdout(io.StringIO()), patch(
                'main.Discovery.discover', return_value=parse_identity_payload(identity_payload())
            ):
                code = main(['discover', '192.0.2.10', '--authorized', '--operator', 'Lab / ticket',
                             '--output', str(json_path)])
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(json_path.read_text(encoding='utf-8'))['scope']['mode'], 'live')
        with redirect_stderr(io.StringIO()), patch('main.Discovery.discover') as discover:
            with self.assertRaises(SystemExit):
                main(['discover', '192.0.2.10', '--authorized', '--operator', 'Lab',
                      '--output', 'device.txt'])
            discover.assert_not_called()

    def test_network_failure_is_inconclusive(self):
        output = io.StringIO()
        with redirect_stdout(output), redirect_stderr(io.StringIO()), patch(
            'main.Discovery.discover', side_effect=TimeoutError('timed out')
        ):
            code = main(['discover', '192.0.2.10', '--authorized', '--operator', 'Lab / ticket'])
        self.assertEqual(code, 1)
        report = json.loads(output.getvalue())
        self.assertIn('inconclusive', report['scope']['outcome'])
        self.assertEqual(report['observations'], [])

    def test_live_suite_cli_authorization_and_report(self):
        from modules.live_tests import LiveTestRunner
        import threading
        cancel = threading.Event()
        cancel.set()
        run = LiveTestRunner().run('192.0.2.10', 'Lab / ticket', True, cancel)
        with redirect_stderr(io.StringIO()), patch('main.LiveTestRunner.run') as execute:
            with self.assertRaises(SystemExit):
                main(['test', '192.0.2.10'])
            execute.assert_not_called()
        output = io.StringIO()
        with redirect_stdout(output), patch('main.LiveTestRunner.run', return_value=run):
            self.assertEqual(main(['test', '192.0.2.10', '--authorized', '--operator', 'Lab / ticket']), 1)
        report = json.loads(output.getvalue())
        self.assertEqual(report['live_test_run']['outcome'], 'cancelled')
        self.assertEqual(report['reproduction']['cli_arguments'][2], 'test')

    def test_coverage_command_is_offline(self):
        output = io.StringIO()
        with redirect_stdout(output), patch('core.connection.socket.create_connection') as connect:
            self.assertEqual(main(['coverage']), 0)
            connect.assert_not_called()
        self.assertTrue(any(item['coverage'] == 'not_implemented' for item in json.loads(output.getvalue())))

    def test_single_case_cli_and_report_reproduction(self):
        from test_live_tests import DeviceSocket
        device = DeviceSocket()
        output = io.StringIO()
        with redirect_stdout(output), patch('core.connection.socket.create_connection', return_value=device), patch(
            'threading.Event.wait', return_value=False
        ):
            code = main(['test', '192.0.2.10', '--authorized', '--operator', 'Lab / ticket', '--case', 'CIP-03'])
        self.assertEqual(code, 0)
        self.assertEqual(device.commands, [0x65, 0x6F, 0x66])
        report = json.loads(output.getvalue())
        self.assertEqual(report['live_test_run']['selected_case'], 'CIP-03')
        self.assertEqual(report['reproduction']['cli_arguments'][-2:], ['--case', 'CIP-03'])

    def test_udp_discovery_cli_requires_authorization_and_reports_transport(self):
        payload = identity_payload()
        response = HEADER.pack(0x0063, len(payload), 0, 0, bytes(8), 0) + payload
        datagram = MagicMock()
        datagram.recvfrom.return_value = (response, ('192.0.2.10', 44818))
        arguments = ['test', '192.0.2.10', '--operator', 'Lab', '--case', 'ENIP-06']
        with redirect_stderr(io.StringIO()), patch('modules.discovery.socket.socket') as create_socket:
            with self.assertRaises(SystemExit):
                main(arguments)
            create_socket.assert_not_called()
        output = io.StringIO()
        with redirect_stdout(output), patch('modules.discovery.socket.socket', return_value=datagram), \
                patch('core.connection.socket.create_connection') as connect:
            self.assertEqual(main([*arguments, '--authorized']), 0)
        connect.assert_not_called()
        create_socket.assert_not_called()
        report = json.loads(output.getvalue())
        self.assertEqual(report['scope']['transport'], 'UDP 44818')
        self.assertEqual(report['scope']['request'], 'Single-target UDP ListIdentity (0x0063)')
        self.assertEqual(report['live_test_run']['exchanges'][0]['transport'], 'UDP')

    def test_multiple_mixed_cases_report_reproduction(self):
        from test_live_tests import DeviceSocket
        from test_protocol import SimulatedSocket
        baseline, fuzz = DeviceSocket(), SimulatedSocket()
        output = io.StringIO()
        with redirect_stdout(output), patch('core.connection.socket.create_connection', side_effect=[baseline, fuzz]), patch(
            'threading.Event.wait', return_value=False
        ):
            code = main(['selected', '192.0.2.10', '--authorized', '--fuzz-authorized',
                         '--operator', 'Lab', '--case', 'CIP-01', '--case', 'FUZ-02'])
        self.assertEqual(code, 0)
        report = json.loads(output.getvalue())
        self.assertEqual(report['live_test_run']['selected_cases'], ['CIP-01', 'FUZ-02'])
        self.assertEqual(report['reproduction']['cli_arguments'][2], 'selected')
        self.assertIn('--fuzz-authorized', report['reproduction']['cli_arguments'])
        self.assertEqual(report['reproduction']['cli_arguments'][-4:], ['--case', 'CIP-01', '--case', 'FUZ-02'])

    def test_single_case_rejected_for_other_commands_and_invalid_ids(self):
        with redirect_stderr(io.StringIO()), patch('core.connection.socket.create_connection') as connect:
            with self.assertRaises(SystemExit):
                main(['coverage', '--case', 'CIP-01'])
            self.assertEqual(main(['test', '192.0.2.10', '--authorized', '--operator', 'Lab', '--case', 'FUZ-01']), 1)
        connect.assert_not_called()

    def test_single_fuzz_case_report_preserves_authorization_and_reproduction(self):
        from test_protocol import SimulatedSocket
        device = SimulatedSocket()
        output = io.StringIO()
        with redirect_stdout(output), patch('core.connection.socket.create_connection', return_value=device), patch(
            'threading.Event.wait', return_value=False
        ):
            code = main(['fuzz', '192.0.2.10', '--authorized', '--fuzz-authorized', '--operator', 'Lab',
                         '--case', 'FUZ-02'])
        self.assertEqual(code, 0)
        self.assertEqual(device.commands, [0x65, 0x6F, 0x66])
        report = json.loads(output.getvalue())
        self.assertEqual(report['live_test_run']['selected_case'], 'FUZ-02')
        self.assertIn('--fuzz-authorized', report['reproduction']['cli_arguments'])
        self.assertEqual(report['reproduction']['cli_arguments'][-2:], ['--case', 'FUZ-02'])

    def test_fuzz_requires_separate_authorization_and_reports_its_mode(self):
        import threading
        from modules.fuzz_tests import FuzzTestRunner
        cancel = threading.Event()
        cancel.set()
        run = FuzzTestRunner().run('192.0.2.10', 'Lab / ticket', True, cancel, fuzz_authorized=True)
        with redirect_stderr(io.StringIO()), patch('main.FuzzTestRunner.run') as execute:
            with self.assertRaises(SystemExit):
                main(['fuzz', '192.0.2.10', '--authorized', '--operator', 'Lab / ticket'])
            execute.assert_not_called()
        output = io.StringIO()
        with redirect_stdout(output), patch('main.FuzzTestRunner.run', return_value=run):
            self.assertEqual(main(['fuzz', '192.0.2.10', '--authorized', '--fuzz-authorized',
                                   '--operator', 'Lab / ticket']), 1)
        report = json.loads(output.getvalue())
        self.assertEqual(report['scope']['request'], 'Bounded CIP fuzz suite')
        self.assertEqual(report['reproduction']['cli_arguments'][2], 'fuzz')
        self.assertIn('--fuzz-authorized', report['reproduction']['cli_arguments'])


if __name__ == '__main__':
    unittest.main()