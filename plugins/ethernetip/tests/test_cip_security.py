import json
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from modules.cip_security import CIPSecurityEvidence, evaluate_cip_security


def evidence_data():
    return {
        'name': 'Lab CIP Security profile',
        'target': '192.0.2.10',
        'evidence_reference': 'OT-123 / vendor export',
        'source': 'Approved device configuration export',
        'mode': 'enabled',
        'secure_transports': ['TLS', 'DTLS'],
        'legacy_plaintext': 'denied',
        'peer_identity_mapping': 'verified',
        'certificate_trust': 'managed',
        'certificate_lifecycle': 'managed',
        'certificates': [{
            'subject': 'CN=lab-controller',
            'issuer': 'CN=Lab Root',
            'sha256_fingerprint': '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef',
            'not_before_utc': '2026-01-01T00:00:00Z',
            'not_after_utc': '2027-01-01T00:00:00Z',
        }],
    }


class CIPSecurityEvidenceTests(unittest.TestCase):
    def load(self, data):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'cip-security.json'
            path.write_text(json.dumps(data), encoding='utf-8')
            return CIPSecurityEvidence.load(str(path))

    def test_load_and_target_validation(self):
        evidence = self.load(evidence_data())
        evidence.validate_target('192.0.2.10')
        with self.assertRaisesRegex(ValueError, 'does not match'):
            evidence.validate_target('192.0.2.11')

    def test_schema_rejects_unsupported_values_and_bad_fingerprint(self):
        data = evidence_data()
        data['mode'] = 'sometimes'
        with self.assertRaisesRegex(ValueError, 'mode'):
            self.load(data)
        data = evidence_data()
        data['secure_transports'] = ['TLS', 'TLS']
        with self.assertRaisesRegex(ValueError, 'distinct'):
            self.load(data)
        data = evidence_data()
        data['certificates'][0]['sha256_fingerprint'] = 'bad'
        with self.assertRaisesRegex(ValueError, '64 hexadecimal'):
            self.load(data)

    def test_certificate_validity_is_evaluated_without_network_access(self):
        evidence = self.load(evidence_data())
        valid = evaluate_cip_security(
            '192.0.2.10', evidence,
            datetime(2026, 12, 1, tzinfo=timezone.utc),
        )
        self.assertEqual(valid['checks'][0]['status'], 'control_verified')
        expired = evaluate_cip_security(
            '192.0.2.10', evidence,
            datetime(2028, 1, 1, tzinfo=timezone.utc),
        )
        self.assertEqual(expired['checks'][0]['status'], 'finding_recorded')
        self.assertIn('does not prove', expired['limitations'])

    def test_no_evidence_is_explicitly_not_assessed(self):
        result = evaluate_cip_security('192.0.2.10', None)
        self.assertIsNone(result['evidence'])
        self.assertEqual(result['checks'], [])
        self.assertIn('Not assessed', result['summary'])

    def test_disabled_mode_may_have_no_secure_transports(self):
        data = {**evidence_data(), 'mode': 'disabled', 'secure_transports': []}
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'evidence.json'
            path.write_text(json.dumps(data), encoding='utf-8-sig')
            evidence = CIPSecurityEvidence.load(str(path))
            self.assertIn('secure transports: none recorded', evaluate_cip_security('192.0.2.10', evidence)['summary'])
            path.write_text(json.dumps({**data, 'mode': 'enabled'}), encoding='utf-8')
            with self.assertRaisesRegex(ValueError, 'secure_transports'):
                CIPSecurityEvidence.load(str(path))


if __name__ == '__main__':
    unittest.main()
