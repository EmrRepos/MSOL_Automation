import json
from dataclasses import asdict, dataclass
from pathlib import Path

from modules.discovery import validate_target
from modules.live_tests import LIVE_CASES


READ_TESTS = tuple((identifier, title) for identifier, title in LIVE_CASES
                   if identifier.startswith('CIP-') or identifier in ('ENIP-01', 'ENIP-02', 'ENIP-03'))


@dataclass(frozen=True)
class SecurityProfile:
    name: str
    target: str
    policy_reference: str
    network_vantage: str
    read_access: dict[str, str]

    @classmethod
    def load(cls, path: str) -> 'SecurityProfile':
        with Path(path).open(encoding='utf-8-sig') as stream:
            data = json.load(stream)
        fields = {'name', 'target', 'policy_reference', 'network_vantage', 'read_access'}
        if not isinstance(data, dict) or set(data) != fields:
            raise ValueError('Profile must contain only name, target, policy_reference, network_vantage and read_access.')
        for field in fields - {'read_access'}:
            if not isinstance(data[field], str) or not data[field].strip():
                raise ValueError(f'Profile {field} must be a non-empty string.')
        rules = data['read_access']
        allowed = {identifier for identifier, _ in READ_TESTS}
        if not isinstance(rules, dict) or not rules:
            raise ValueError('Profile read_access must be a non-empty object of test IDs and allow/deny expectations.')
        if any(identifier not in allowed or expectation not in ('allow', 'deny')
               for identifier, expectation in rules.items()):
            raise ValueError('Profile rules must use baseline read test IDs (ENIP-01..03 or CIP-01..07) and allow/deny.')
        return cls(data['name'].strip(), validate_target(data['target']),
                   data['policy_reference'].strip(), data['network_vantage'].strip(), dict(rules))

    def validate_target(self, target: str) -> None:
        if self.target != validate_target(target):
            raise ValueError(f'Profile target {self.target} does not match assessment target {target}.')


def evaluate_policy(target: str, mode: str, run: dict | None,
                    profile: SecurityProfile | None = None) -> dict:
    """Evaluate existing evidence only; never send traffic or infer an access policy."""
    if profile:
        profile.validate_target(target)
    results = {item['id']: item for item in run['test_results']} if run and mode == 'live' else {}
    checks = []
    for identifier, title in READ_TESTS:
        expectation = profile.read_access.get(identifier) if profile else None
        result = results.get(identifier)
        status = 'not_assessed'
        reason = 'No approved read-access policy supplied.'
        if expectation:
            if not result or result['status'] == 'not_run':
                reason = 'No live result for this policy rule.'
            elif result['status'] == 'observed':
                status = 'matches_expectation' if expectation == 'allow' else 'policy_violation'
                reason = ('Read response observed as permitted.' if expectation == 'allow' else
                          'Read response observed where the supplied policy requires denial. '
                          'Verify the source network and policy scope; this is not a confirmed device vulnerability.')
            elif result['status'] == 'access_denied':
                status = 'matches_expectation' if expectation == 'deny' else 'needs_review'
                reason = ('Explicit read denial observed as required.' if expectation == 'deny' else
                          'Read was denied although the supplied policy allows it; check configuration and compatibility.')
            else:
                reason = ('Unsupported, malformed or failed responses do not establish that an access control works. '
                          f"Protocol result: {result['status']}.")
        checks.append({
            'test_id': identifier, 'title': title, 'expected_access': expectation or 'unspecified',
            'status': status, 'detail': reason,
            'protocol_status': result['status'] if result else 'not_run',
            'exchange_indices': list(result['exchange_indices']) if result else [],
        })
    return {
        'profile': asdict(profile) if profile else None,
        'checks': checks,
        'policy_violation_count': sum(item['status'] == 'policy_violation' for item in checks),
        'limitations': 'Policy and network vantage are operator supplied, not independently verified. '
                       'Matching one read expectation is not a device-wide security pass. '
                       'No write protection, web authentication, TLS/DTLS, CVE applicability or availability verdict is made.',
    }
