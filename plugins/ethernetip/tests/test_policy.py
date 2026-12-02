import json
import tempfile
import unittest
from pathlib import Path

from modules.policy import READ_TESTS, SecurityProfile, evaluate_policy


class PolicyTests(unittest.TestCase):
    def profile(self, expectation='deny'):
        return SecurityProfile('Lab policy', '192.0.2.10', 'Approved test policy',
                               'Isolated test VLAN', {'CIP-01': expectation})

    def run_evidence(self, status):
        return {'test_results': [{'id': 'CIP-01', 'status': status, 'exchange_indices': [0]}]}

    def test_only_observed_read_against_explicit_denial_is_a_policy_violation(self):
        for protocol_status, expected in (
            ('observed', 'policy_violation'), ('access_denied', 'matches_expectation'),
            ('unsupported', 'not_assessed'), ('inconclusive', 'not_assessed'),
            ('protocol_anomaly', 'not_assessed'), ('not_run', 'not_assessed'),
        ):
            with self.subTest(protocol_status=protocol_status):
                assessment = evaluate_policy('192.0.2.10', 'live', self.run_evidence(protocol_status), self.profile())
                check = next(item for item in assessment['checks'] if item['test_id'] == 'CIP-01')
                self.assertEqual(check['status'], expected)
                self.assertEqual(check['exchange_indices'], [0])
                self.assertEqual(assessment['policy_violation_count'], int(expected == 'policy_violation'))

    def test_no_policy_and_synthetic_evidence_never_produce_a_security_verdict(self):
        for mode, profile in (('live', None), ('sample', self.profile()), ('manual', self.profile())):
            assessment = evaluate_policy('192.0.2.10', mode, self.run_evidence('observed'), profile)
            self.assertTrue(all(item['status'] == 'not_assessed' for item in assessment['checks']))
            self.assertEqual(len(assessment['checks']), len(READ_TESTS))

    def test_permitted_read_denial_requires_review_not_a_security_finding(self):
        assessment = evaluate_policy('192.0.2.10', 'live', self.run_evidence('access_denied'), self.profile('allow'))
        self.assertEqual(assessment['policy_violation_count'], 0)
        check = next(item for item in assessment['checks'] if item['test_id'] == 'CIP-01')
        self.assertEqual(check['status'], 'needs_review')

    def test_profile_rejects_wrong_target(self):
        with self.assertRaisesRegex(ValueError, 'does not match'):
            evaluate_policy('192.0.2.11', 'live', None, self.profile())

    def test_profile_loading_rejects_invalid_and_unsafe_rule_types(self):
        valid = {'name': 'Lab', 'target': '192.0.2.10', 'policy_reference': 'Lab policy',
                 'network_vantage': 'Test VLAN', 'read_access': {'CIP-01': 'deny'}}
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'policy.json'
            path.write_text(json.dumps(valid), encoding='utf-8')
            self.assertEqual(SecurityProfile.load(str(path)).read_access, {'CIP-01': 'deny'})
            for change in (
                {'read_access': {'FUZ-01': 'allow'}}, {'read_access': {'ENIP-04': 'deny'}},
                {'read_access': {'CIP-01': True}}, {'read_access': {}},
                {'network_vantage': ''}, {'target': 'hostname'}, {'writes': True},
            ):
                with self.subTest(change=change):
                    path.write_text(json.dumps({**valid, **change}), encoding='utf-8')
                    with self.assertRaises(ValueError):
                        SecurityProfile.load(str(path))
