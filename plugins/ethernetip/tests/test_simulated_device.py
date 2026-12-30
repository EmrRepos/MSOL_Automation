import tempfile
import threading
import unittest
from pathlib import Path

from device_simulator import SimulatedDevice
from modules.fuzz_tests import ALL_FUZZ_CASES, FuzzTestRunner
from modules.live_tests import LiveTestRunner, SelectedTestRunner
from modules.security import SecurityAssessment
from reports.report import ReportGenerator


class SimulatedDeviceTests(unittest.TestCase):
    ADDRESS = '127.0.0.44'

    def device(self, fault=None):
        try:
            device = SimulatedDevice(self.ADDRESS, fault)
        except OSError as exc:
            self.skipTest(f'Loopback TCP 44818 is unavailable: {exc}')
        self.addCleanup(device.close)
        return device

    def fuzz(self, cancel=None, progress=None, case_ids=('FUZ-01', 'FUZ-02')):
        return FuzzTestRunner(0.5).run(self.ADDRESS, 'Lab', True, cancel, fuzz_authorized=True,
                                       progress=progress, case_ids=case_ids)

    def report(self, run):
        return ReportGenerator().build(self.ADDRESS, 'Lab', True, 'live', run['outcome'], [],
                                       SecurityAssessment(), run['started_at_utc'], live_run=run)

    def test_healthy_device_needs_no_post_fault_check(self):
        device = self.device()
        run = self.fuzz()
        self.assertEqual(run['outcome'], 'completed')
        self.assertEqual(run['device_checks'], [])
        self.assertNotIn(0x63, device.commands)

    def test_crash_is_reported_as_unresponsive_and_becomes_candidate(self):
        self.device('crash')
        run = self.fuzz()
        results = {item['id']: item['status'] for item in run['test_results']}
        self.assertEqual(results['FUZ-01'], 'device_unresponsive')
        self.assertEqual(results['FUZ-02'], 'not_run')
        self.assertEqual(run['outcome'], 'incomplete')
        self.assertEqual(run['device_checks'][0]['after_case'], 'FUZ-01')
        self.assertIn('did not respond after FUZ-01', run['stop_reason'])
        report = self.report(run)
        self.assertEqual([item['test_id'] for item in report['developer_review_candidates']], ['FUZ-01'])
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'report.pdf'
            ReportGenerator().save(str(path), report)
            self.assertTrue(path.read_bytes().startswith(b'%PDF'))

    def test_fault_on_a_live_device_stays_inconclusive(self):
        for fault in ('drop', 'silent'):
            with self.subTest(fault=fault):
                device = self.device(fault)
                run = self.fuzz()
                device.close()
                self.assertEqual(run['test_results'][0]['status'], 'inconclusive')
                check = run['device_checks'][0]
                self.assertEqual(check['status'], 'responsive')
                self.assertEqual(run['exchanges'][check['exchange_indices'][0]]['command'], '0x0063')
                self.assertEqual(device.commands, [0x65, 0x6F, 0x63])
                self.assertEqual(self.report(run)['developer_review_candidates'], [])

    def test_stop_prevents_post_fault_traffic(self):
        device = self.device('drop')
        cancel = threading.Event()

        def progress(message):
            if message.startswith('Checking whether'):
                cancel.set()

        run = self.fuzz(cancel, progress)
        self.assertEqual(run['outcome'], 'cancelled')
        self.assertEqual(run['device_checks'][0]['status'], 'not_run')
        self.assertEqual(device.commands, [0x65, 0x6F])

    def test_mixed_run_keeps_check_and_offsets_evidence(self):
        self.device('drop')
        run = SelectedTestRunner(0.5).run(self.ADDRESS, 'Lab', True, ('ENIP-01', 'FUZ-01'), fuzz_authorized=True)
        check = run['device_checks'][0]
        self.assertEqual(check['status'], 'responsive')
        self.assertEqual(check['exchange_indices'], [len(run['exchanges']) - 1])
        self.assertEqual(run['exchanges'][-1]['command'], '0x0063')

    def test_all_fuzz_cases_finish_on_a_conforming_device(self):
        device = self.device()
        run = self.fuzz(case_ids=tuple(identifier for identifier, _, _ in ALL_FUZZ_CASES))
        self.assertEqual((run['outcome'], run['stop_reason']), ('completed', None))
        results = {item['id']: item for item in run['test_results']}
        self.assertEqual({item['status'] for item in results.values()}, {'observed'})
        self.assertEqual(results['FUZ-05']['encapsulation_status'], '0x00000001')
        self.assertEqual(results['FUZ-08']['encapsulation_status'], '0x00000064')
        self.assertEqual([item['after_case'] for item in run['device_checks']], ['FUZ-06', 'FUZ-07'])
        self.assertEqual(device.commands.count(0x65), 1)
        self.assertEqual(device.sessions, set())
        self.assertLessEqual(device.connections, run['limits']['max_connections'])
        self.assertLessEqual(len(run['exchanges']), run['limits']['max_requests'])

    def test_crash_on_encapsulation_case_stops_the_run(self):
        self.device('crash_options')
        run = self.fuzz(case_ids=('FUZ-06', 'FUZ-07'))
        results = {item['id']: item['status'] for item in run['test_results']}
        self.assertEqual((results['FUZ-06'], results['FUZ-07']), ('device_unresponsive', 'not_run'))
        self.assertEqual(run['outcome'], 'incomplete')

    def test_failed_connection_does_not_blame_an_unsent_case(self):
        device = self.device()
        device.close()
        run = self.fuzz(case_ids=('FUZ-06',))
        result = next(item for item in run['test_results'] if item['id'] == 'FUZ-06')
        self.assertEqual(result['status'], 'inconclusive')
        self.assertIn('no test request was sent', result['detail'])
        self.assertEqual((run['exchanges'], run['device_checks']), ([], []))

    def test_baseline_continues_after_one_unexpected_reply(self):
        for fault, case_id, status in (('bad_length', 'CIP-03', 'protocol_anomaly'),
                                       ('services_status', 'ENIP-02', 'inconclusive')):
            with self.subTest(fault=fault):
                device = self.device(fault)
                run = LiveTestRunner(0.5).run(self.ADDRESS, 'Lab', True)
                device.close()
                results = {item['id']: item['status'] for item in run['test_results'] if item['id'] != 'ENIP-06'}
                self.assertEqual(results.pop(case_id), status)
                self.assertEqual(set(results.values()), {'observed'})
                self.assertEqual(run['outcome'], 'completed')
                self.assertEqual(run['unexpected_replies'], [case_id])

    def test_full_session_table_is_incomplete_with_reason(self):
        self.device('no_session')
        run = LiveTestRunner(0.5).run(self.ADDRESS, 'Lab', True)
        self.assertEqual(run['outcome'], 'incomplete')
        self.assertIn('0x00000002', run['stop_reason'])

    def test_unexpected_baseline_reply_blocks_mixed_fuzz_phase(self):
        device = self.device('bad_length')
        run = SelectedTestRunner(0.5).run(self.ADDRESS, 'Lab', True, ('CIP-03', 'FUZ-01'), fuzz_authorized=True)
        self.assertEqual(run['outcome'], 'incomplete')
        self.assertIn('Unexpected baseline replies (CIP-03)', run['stop_reason'])
        self.assertEqual(device.commands, [0x65, 0x6F, 0x66])


if __name__ == '__main__':
    unittest.main()
