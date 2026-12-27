import struct
import threading
import unittest
from unittest.mock import patch

from core.cip import parse_cip_response
from core.connection import ProtocolError
from modules.discovery import HEADER
from modules.security import SecurityAssessment
from modules.write_tests import WriteDenialRunner
from reports.report import ReportGenerator
from test_protocol import SimulatedSocket


class WriteSocket(SimulatedSocket):
    def __init__(self, write_status=0x0E, *, changed=False, write_timeout=False, pre_read_status=0):
        super().__init__()
        self.write_status = write_status
        self.changed = changed
        self.write_timeout = write_timeout
        self.pre_read_status = pre_read_status
        self.wrote = False

    def sendall(self, request):
        command, _, session, _, context, _ = HEADER.unpack(request[:24])
        if command != 0x6F:
            return super().sendall(request)
        self.requests.append(request)
        self.commands.append(command)
        cip = request[40:]
        attribute = cip[7]
        if cip[0] == 0x10:
            self.wrote = True
            if self.write_timeout:
                raise TimeoutError('simulated write response timeout')
            response = bytes((0x90, 0, self.write_status, 0))
        else:
            value = attribute * 10 + int(self.changed and self.wrote)
            response = bytes((0x8E, 0, self.pre_read_status, 0))
            if not self.pre_read_status:
                response += struct.pack('<H', value)
        payload = struct.pack('<IHHHHHH', 0, 0, 2, 0, 0, 0xB2, len(response)) + response
        self.buffer = HEADER.pack(command, len(payload), session, 0, context, 0) + payload


class WriteTests(unittest.TestCase):
    def execute(self, device, cancel=None):
        with patch('core.connection.socket.create_connection', return_value=device), \
                patch('threading.Event.wait', return_value=False):
            return WriteDenialRunner().run('192.0.2.10', 'Isolated lab / ticket', True, cancel,
                                           write_authorized=True, isolated_lab=True)

    def test_authorization_and_isolation_are_required_before_network(self):
        for flags in ({}, {'write_authorized': True}, {'isolated_lab': True}):
            with self.subTest(flags=flags), patch('core.connection.socket.create_connection') as connect:
                with self.assertRaises(ValueError):
                    WriteDenialRunner().run('192.0.2.10', 'Lab', True, **flags)
                connect.assert_not_called()
        cancel = threading.Event()
        cancel.set()
        with patch('core.connection.socket.create_connection') as connect:
            result = WriteDenialRunner().run('192.0.2.10', 'Lab', True, cancel,
                                             write_authorized=True, isolated_lab=True)
        connect.assert_not_called()
        self.assertEqual(result['outcome'], 'cancelled')

    def test_denials_send_only_original_values_to_fixed_identity_paths(self):
        device = WriteSocket()
        run = self.execute(device)
        self.assertEqual(run['outcome'], 'completed')
        self.assertEqual(len(device.requests), 11)
        self.assertTrue(all(result['status'] == 'observed' for result in run['test_results']))
        self.assertTrue(all(result['readback_verified'] for result in run['test_results']))
        writes = [request[40:] for request in device.requests if request[0] == 0x6F and request[40] == 0x10]
        self.assertEqual(writes, [bytes((0x10, 3, 0x20, 1, 0x24, 1, 0x30, attribute)) +
                                  struct.pack('<H', attribute * 10) for attribute in (1, 2, 3)])
        self.assertEqual(device.commands[-1], 0x66)
        self.assertTrue(device.closed)
        self.assertFalse(run['device_state_unverified'])

    def test_unexpected_acceptance_stops_and_does_not_claim_mutation(self):
        device = WriteSocket(write_status=0)
        run = self.execute(device)
        self.assertEqual(run['outcome'], 'incomplete')
        self.assertEqual(len(device.requests), 5)
        self.assertEqual(run['test_results'][0]['status'], 'protocol_anomaly')
        self.assertIn('does not prove', run['test_results'][0]['detail'])
        self.assertTrue(run['test_results'][0]['readback_verified'])
        self.assertEqual(run['test_results'][1]['status'], 'not_run')
        report = ReportGenerator().build(run['target'], run['operator'], True, 'live', run['outcome'],
                                          [], SecurityAssessment(), live_run=run)
        self.assertIn('not a confirmed vulnerability', report['developer_review_candidates'][0]['classification'])
        self.assertIn('--write-authorized', report['reproduction']['cli_arguments'])
        self.assertNotIn('--case', report['reproduction']['cli_arguments'])
        run['isolated_lab_attested'] = False
        with self.assertRaisesRegex(ValueError, 'isolated-bench'):
            ReportGenerator().build(run['target'], run['operator'], True, 'live', run['outcome'],
                                     [], SecurityAssessment(), live_run=run)

    def test_changed_readback_or_write_timeout_stops_without_corrective_writes(self):
        for device in (WriteSocket(changed=True), WriteSocket(write_timeout=True)):
            with self.subTest(device=device):
                run = self.execute(device)
                self.assertEqual(run['outcome'], 'incomplete')
                self.assertTrue(run['device_state_unverified'])
                writes = [request for request in device.requests if request[0] == 0x6F and request[40] == 0x10]
                self.assertEqual(len(writes), 1)

    def test_denied_pre_read_prevents_all_writes(self):
        device = WriteSocket(pre_read_status=0x0F)
        run = self.execute(device)
        self.assertTrue(all(not result['write_attempted'] for result in run['test_results']))
        self.assertTrue(all('no write sent' in result['detail'] for result in run['test_results']))
        self.assertFalse(any(request[0] == 0x6F and request[40] == 0x10 for request in device.requests))

    def test_cancel_after_original_read_does_not_send_write(self):
        device = WriteSocket()
        cancel = threading.Event()
        send = device.sendall

        def cancel_after_read(request):
            send(request)
            if request[0] == 0x6F:
                cancel.set()

        device.sendall = cancel_after_read
        run = self.execute(device, cancel)
        self.assertEqual(run['outcome'], 'cancelled')
        self.assertFalse(any(item['write_attempted'] for item in run['test_results']))
        self.assertEqual(device.commands[-1], 0x66)

    def test_expired_budget_after_pacing_does_not_send_next_request(self):
        device = WriteSocket()
        clock = [0.0]

        def expire(_delay):
            clock[0] = 1000.0
            return False

        with patch('core.connection.socket.create_connection', return_value=device), \
                patch('modules.write_tests.time.monotonic', side_effect=lambda: clock[0]), \
                patch('threading.Event.wait', side_effect=expire):
            run = WriteDenialRunner().run('192.0.2.10', 'Lab', True,
                                           write_authorized=True, isolated_lab=True)
        self.assertEqual(run['outcome'], 'incomplete')
        self.assertIn('budget', run['stop_reason'])
        self.assertEqual(device.commands, [0x65, 0x66])
        self.assertFalse(any(item['write_attempted'] for item in run['test_results']))

    def test_write_response_service_requires_explicit_parser_expectation(self):
        response = bytes((0x90, 0, 0x0E, 0))
        with self.assertRaises(ProtocolError):
            parse_cip_response(response)
        self.assertEqual(parse_cip_response(response, expected_service=0x90).general_status, 0x0E)
