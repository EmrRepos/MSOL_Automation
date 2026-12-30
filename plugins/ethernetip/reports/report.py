import json
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path

from reportlab.platypus.doctemplate import LayoutError

from modules.discovery import Identity, validate_target
from modules.cip_security import CIPSecurityEvidence, evaluate_cip_security
from modules.live_tests import coverage_matrix
from modules.policy import SecurityProfile, evaluate_policy
from modules.security import REFERENCES, SecurityAssessment
from reports.pdf import save_pdf, save_write_simulation_pdf


class ReportGenerator:
    def build(self, target: str, operator: str, authorized: bool, mode: str,
              outcome: str, identities: list[Identity], assessment: SecurityAssessment,
              observed_at: str | None = None, live_run: dict | None = None,
              completed_at: str | None = None, request_description: str | None = None,
              profile: SecurityProfile | None = None,
              cip_security: CIPSecurityEvidence | None = None) -> dict:
        if mode not in ('live', 'sample', 'manual'):
            raise ValueError('Unknown evidence mode.')
        target = validate_target(target)
        if not operator.strip():
            raise ValueError('An operator and scope reference are required.')
        if mode == 'live' and not authorized:
            raise ValueError('Live evidence requires an authorization attestation.')
        if live_run is not None and (mode != 'live' or live_run.get('target') != target
                                     or live_run.get('operator') != operator.strip()
                                     or live_run.get('authorization_attested') is not True):
            raise ValueError('Live-suite evidence must match the authorized report scope.')
        mixed = bool(live_run and live_run['suite'] == 'bounded-selected-mixed-v1')
        fuzz = bool(live_run and live_run['suite'] in ('bounded-cip-fuzz-v1', 'bounded-selected-mixed-v1'))
        writes = bool(live_run and live_run['suite'] == 'bounded-identity-write-denial-v1')
        if writes and live_run is not None and (
            live_run.get('write_authorization_attested') is not True or live_run.get('isolated_lab_attested') is not True
        ):
            raise ValueError('Live write-denial evidence requires separate write approval and isolated-bench attestation.')
        if fuzz and live_run is not None and live_run.get('fuzz_authorization_attested') is not True:
            raise ValueError('Fuzz-suite evidence requires separate fuzz authorization.')
        selected_cases = (live_run.get('selected_cases') or
                          ([live_run['selected_case']] if live_run.get('selected_case') else [])) if live_run else []
        transports = {exchange.get('transport', 'TCP') for exchange in live_run.get('exchanges', [])} if live_run else set()
        if live_run:
            if selected_cases:
                transports.update('UDP' if identifier == 'ENIP-06' else 'TCP' for identifier in selected_cases)
            else:
                transports.add('TCP')
        else:
            transports.add('TCP')
        transport = ', '.join(f'{name} 44818' for name in ('TCP', 'UDP') if name in transports)
        if selected_cases == ['ENIP-06']:
            request = 'Single-target UDP ListIdentity (0x0063)'
        elif mixed:
            request = ('Bounded mixed baseline and fuzz selection with UDP ListIdentity'
                       if 'ENIP-06' in selected_cases else 'Bounded mixed baseline and fuzz selection')
        elif 'ENIP-06' in selected_cases:
            request = 'Bounded Identity/CIP selection with single-target UDP ListIdentity'
        else:
            request = ('Bounded same-value Identity write-denial checks' if writes else
                       'Bounded mixed baseline and fuzz selection' if mixed else
                       'Bounded CIP fuzz suite' if fuzz else
                       'Bounded Identity/CIP baseline' if live_run else
                       (request_description or 'ListIdentity (0x0063)') if mode == 'live' else 'No live request')
        candidates = []
        if live_run:
            for result in live_run['test_results']:
                if result['status'] == 'protocol_anomaly':
                    candidates.append({
                        'test_id': result['id'], 'title': result['title'],
                        'classification': ('Unexpected Identity write behavior requiring developer verification; '
                                           'not a confirmed vulnerability.' if writes else
                                           'Protocol anomaly requiring developer verification; not a confirmed vulnerability.'),
                        'expected': ('Write denied for read-only Identity metadata; read-back unchanged.' if writes else
                                     'A structurally valid response to the documented request, or a valid rejection.'),
                        'actual': result['detail'], 'exchange_indices': result['exchange_indices'],
                        'next_action': 'Compare the captured bytes with applicable vendor/ODVA specifications; '
                                       'repeat only on approved isolated hardware and document operational impact.',
                    })
                elif result['status'] == 'device_unresponsive':
                    check = next(item for item in live_run['device_checks'] if item['after_case'] == result['id'])
                    candidates.append({
                        'test_id': result['id'], 'title': result['title'],
                        'classification': 'Device stopped responding after a fuzz request; possible availability '
                                          'impact, not a confirmed vulnerability.',
                        'expected': 'The device rejects or ignores the request and still answers ListIdentity.',
                        'actual': result['detail'],
                        'exchange_indices': result['exchange_indices'] + check['exchange_indices'],
                        'next_action': 'Inspect the device and network path now: a crash, reboot, filtering or link loss '
                                       'can look the same. Check device logs, recover it, and reproduce only on isolated hardware.',
                    })
            candidates.extend({'classification': 'Identity consistency observation requiring developer review',
                               **item} for item in live_run['consistency_observations'])
        return {
            'schema_version': '1.1',
            'generated_at_utc': datetime.now(timezone.utc).isoformat(),
            'scope': {
                'target': target, 'operator_and_scope': operator.strip(),
                'authorization_attested': authorized, 'mode': mode,
                'transport': transport,
                'request': request,
                'observed_at_utc': observed_at,
                'completed_at_utc': live_run.get('completed_at_utc') if live_run else completed_at,
                'outcome': outcome,
            },
            'identities': [asdict(identity) for identity in identities],
            'observations': assessment.observations(identities),
            'attack_surface_reviews': assessment.catalog(),
            'live_test_run': live_run,
            'coverage_matrix': coverage_matrix(),
            'developer_review_candidates': candidates,
            'security_policy': evaluate_policy(target, mode, live_run, profile),
            'cip_security': evaluate_cip_security(target, cip_security),
            'reproduction': {
                'prerequisites': 'Same approved target, network vantage point, device build/configuration and maintenance conditions.' +
                                 (' Supply the same policy file with --profile.' if profile else '') +
                                 (' Supply the same evidence file with --cip-security-evidence.' if cip_security else ''),
                'cli_arguments': (['python', 'main.py', 'write-test' if writes else 'selected' if mixed else 'fuzz' if fuzz else 'test', target, '--authorized',
                                   '--operator', operator.strip(), '--timeout',
                                   str(live_run['limits']['request_timeout_seconds'])] +
                                  (['--fuzz-authorized'] if fuzz else []) +
                                  (['--write-authorized', '--isolated-lab'] if writes else
                                   [value for identifier in selected_cases for value in ('--case', identifier)])
                                  if live_run else None),
                'evidence': 'Live-suite exchanges contain exact bounded wire bytes, timestamps and timings. '
                            'Session handles and sender contexts will differ on subsequent runs.',
                'missing_context': 'Attach vendor/model, hardware series, exact firmware build, EDS/profile, '
                                   'expected access policy, topology, device logs and observed process impact.',
            },
            'limitations': [
                'Sample mode contains synthetic data, not device evidence.',
                'Authorization is an operator attestation, not independently verified.',
                'Read-only and malformed traffic can affect fragile ICS devices; use an approved window.',
                'The baseline suite reads Identity attributes 1-7. The separately enabled fuzz suite sends '
                'four boundary or malformed CIP requests by default; explicitly selected encapsulation and session-negative '
                'cases add invalid command, options, length and unregistered-handle checks. '
                'Neither sends write services, resets, I/O traffic or flooding.',
                'The separate live write-denial suite repeats the original values of Identity attributes 1-3 only. '
                'It does not prove arbitrary modification, authentication bypass or device-wide write protection. '
                'Even same-value writes can have side effects. No automatic corrective writes or retries are attempted.',
                'A sent UnregisterSession and local socket closure do not prove remote session deletion.',
                'Packet evidence hashes detect changes only against a separately trusted hash; they are not signatures.',
                'No vulnerability, CVE applicability or compliance verdict is inferred from identity.',
                'A timeout, denial or empty response is inconclusive, not proof of security.',
                'Review decisions and evidence are operator supplied, not automated verification.',
                'The catalog is a starting point, not exhaustive or a standards conformance assessment.',
            ],
            'references': REFERENCES,
        }

    def save(self, path: str, report: dict, *, include_packet_evidence: bool = True) -> None:
        destination = Path(path)
        if destination.suffix.lower() not in ('.pdf', '.json'):
            raise ValueError('Report output must use a .pdf or .json extension.')
        destination.parent.mkdir(parents=True, exist_ok=True)
        if destination.suffix.lower() == '.json':
            destination.write_text(json.dumps(report, indent=2, ensure_ascii=True), encoding='utf-8')
            return
        try:
            save_pdf(path, report, include_packet_evidence=include_packet_evidence)
        except LayoutError as exc:
            raise ValueError(f'Could not format the PDF report: {exc}') from exc

    def save_write_simulation(self, path: str, simulation: dict) -> None:
        if (simulation.get('mode') != 'offline_write_simulation'
                or simulation.get('synthetic') is not True
                or simulation.get('network_requests') != 0):
            raise ValueError('Write simulation reports require synthetic offline data.')
        destination = Path(path)
        if destination.suffix.lower() == '.json':
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_text(json.dumps(simulation, indent=2, ensure_ascii=True), encoding='utf-8')
            return
        if destination.suffix.lower() != '.pdf':
            raise ValueError('Report output must use a .pdf or .json extension.')
        destination.parent.mkdir(parents=True, exist_ok=True)
        try:
            save_write_simulation_pdf(path, simulation)
        except LayoutError as exc:
            raise ValueError(f'Could not format the simulation PDF: {exc}') from exc
