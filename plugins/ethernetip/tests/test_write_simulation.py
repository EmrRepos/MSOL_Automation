import unittest
from unittest.mock import patch

from modules.write_simulation import run_write_simulation


class WriteSimulationTests(unittest.TestCase):
    def test_allowed_denied_faulty_and_restoration_scenarios_are_offline(self):
        with patch('socket.socket') as socket, patch('socket.create_connection') as connect:
            simulation = run_write_simulation()
        socket.assert_not_called()
        connect.assert_not_called()
        results = simulation['results']
        self.assertEqual([item['outcome'] for item in results], [
            'matches_expectation', 'matches_expectation', 'policy_violation',
            'verification_failed', 'restoration_failed',
        ])
        self.assertEqual(results[0]['observed_value'], 11)
        self.assertEqual(results[0]['final_value'], results[0]['original_value'])
        self.assertEqual(results[0]['restoration'], 'verified')
        self.assertEqual(results[1]['write_status'], 'denied')
        self.assertEqual(results[1]['observed_value'], results[1]['original_value'])
        self.assertEqual(results[2]['assessment'], 'policy_violation')
        self.assertEqual(results[2]['restoration'], 'verified')
        self.assertEqual(results[3]['observed_value'], results[3]['original_value'])
        self.assertEqual(results[4]['restoration'], 'failed')
        self.assertNotEqual(results[4]['final_value'], results[4]['original_value'])
        self.assertIn('denied', ' '.join(results[4]['trace']))

    def test_each_simulation_starts_with_fresh_memory(self):
        first = run_write_simulation()
        second = run_write_simulation()
        self.assertEqual(first['results'], second['results'])
        self.assertTrue(all(result['original_value'] == 10 for result in second['results']))
