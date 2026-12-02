import hashlib
import json
import struct
import threading
import time
from collections.abc import Callable
from datetime import datetime, timezone

from core.cip import CIPClient, decode_identity_attribute, parse_rr_data
from core.connection import EIPConnection, ProtocolError
from core.session import SessionManager
from modules.discovery import validate_target


WRITE_CASES = (
    ('WRITE-01', 'Vendor ID same-value write denial', 1),
    ('WRITE-02', 'Device type same-value write denial', 2),
    ('WRITE-03', 'Product code same-value write denial', 3),
)


class WriteStopped(Exception):
    pass


class WriteDenialRunner:
    def __init__(self, timeout: float = 3.0) -> None:
        if not 0.2 <= timeout <= 5.0:
            raise ValueError('Timeout must be between 0.2 and 5 seconds.')
        self.timeout = timeout

    def run(self, target: str, operator: str, authorized: bool = False,
            cancel: threading.Event | None = None, *, write_authorized: bool = False,
            isolated_lab: bool = False, progress: Callable[[str], None] | None = None) -> dict:
        target = validate_target(target)
        if not authorized or not write_authorized or not isolated_lab or not operator.strip():
            raise ValueError('Live write-denial tests require authorization, separate write approval, '
                             'isolated bench attestation and an operator/scope reference.')
        cancel = cancel if cancel is not None else threading.Event()
        connection = EIPConnection(target, self.timeout)
        session = SessionManager(connection)
        started = time.monotonic()
        deadline = started + 60.0
        last_request = None
        results = [{'id': identifier, 'title': title, 'status': 'not_run', 'detail': 'Not reached.',
                    'exchange_indices': [], 'write_attempted': False, 'readback_verified': False}
                   for identifier, title, _ in WRITE_CASES]
        run = {
            'suite': 'bounded-identity-write-denial-v1', 'target': target, 'operator': operator.strip(),
            'authorization_attested': True, 'write_authorization_attested': True,
            'isolated_lab_attested': True, 'started_at_utc': datetime.now(timezone.utc).isoformat(),
            'selected_cases': [identifier for identifier, _, _ in WRITE_CASES],
            'outcome': 'completed', 'stop_reason': None,
            'limits': {'max_requests': 11, 'max_sessions': 1, 'max_payload_bytes': 16384,
                       'request_timeout_seconds': self.timeout, 'minimum_request_interval_seconds': 1.0,
                       'work_budget_seconds': 60, 'cleanup_send_budget_seconds': self.timeout,
                       'automatic_retries': 0},
        }

        def before_request() -> None:
            nonlocal last_request
            if cancel.is_set():
                raise WriteStopped('Cancelled; no further test requests sent.')
            delay = 0 if last_request is None else max(0.0, 1.0 - (time.monotonic() - last_request))
            if time.monotonic() + delay >= deadline:
                raise WriteStopped('60-second work budget reached.')
            if delay and cancel.wait(delay):
                raise WriteStopped('Cancelled while pacing; no further test requests sent.')
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise WriteStopped('60-second work budget reached.')
            connection.timeout = min(self.timeout, remaining)
            last_request = time.monotonic()

        try:
            if cancel.is_set():
                raise WriteStopped('Cancelled before connecting.')
            with connection:
                try:
                    before_request()
                    session.register()
                    client = CIPClient(session)
                    for result, (_, _, attribute) in zip(results, WRITE_CASES):
                        index = len(connection.exchanges)
                        if progress:
                            progress(f"{result['id']}: starting {result['title']}")
                        try:
                            before_request()
                            original = client.read_identity_attribute(attribute)
                            if original.general_status:
                                result.update(status='inconclusive',
                                              detail=f'Pre-read rejected (0x{original.general_status:02X}); no write sent.')
                                continue
                            decode_identity_attribute(attribute, original.data)
                            result['original_hex'] = original.data.hex()
                            before_request()
                            # Fixed Identity path and bytes from the immediately preceding validated read only.
                            request = bytes((0x10, 3, 0x20, 1, 0x24, 1, 0x30, attribute)) + original.data
                            payload = struct.pack('<IHHHHHH', 0, 0, 2, 0, 0, 0xB2, len(request)) + request
                            result['write_attempted'] = True
                            _, response = connection.exchange(0x006F, payload, session.handle)
                            written = parse_rr_data(response, expected_service=0x90)
                            if written.data:
                                raise ProtocolError('Unexpected data in Set_Attribute_Single response.')
                            result.update(general_status=f'0x{written.general_status:02X}',
                                          additional_status=list(written.additional_status))
                            before_request()
                            readback = client.read_identity_attribute(attribute)
                            if readback.general_status:
                                raise WriteStopped('Post-write read rejected; device metadata state is unverified.')
                            decode_identity_attribute(attribute, readback.data)
                            result['readback_hex'] = readback.data.hex()
                            if readback.data != original.data:
                                result.update(status='protocol_anomaly',
                                              detail='Identity metadata changed after a same-value request. '
                                                     'Stopped; no automatic corrective write attempted.')
                                raise WriteStopped(result['detail'])
                            result['readback_verified'] = True
                            if written.general_status == 0:
                                result.update(status='protocol_anomaly',
                                              detail='Same-value write unexpectedly accepted for read-only Identity metadata. '
                                                     'Read-back unchanged; this does not prove a value can be changed '
                                                     'or establish an authentication bypass.')
                                raise WriteStopped('Unexpected write acceptance; remaining write checks stopped.')
                            if written.general_status in (0x08, 0x0E, 0x0F):
                                result.update(status='observed',
                                              detail='Write rejected (service unsupported, attribute not settable, '
                                                     'or privilege violation); read-back unchanged. '
                                                     'This verifies only this request, not device-wide write protection.')
                            else:
                                result.update(status='inconclusive',
                                              detail='Other CIP rejection observed; read-back unchanged. Review status and specification.')
                        except (OSError, ValueError, WriteStopped) as exc:
                            if result['status'] != 'protocol_anomaly':
                                result.update(status='inconclusive', detail=str(exc))
                            raise
                        finally:
                            result['exchange_indices'] = list(range(index, len(connection.exchanges)))
                            if progress:
                                progress(f"{result['id']}: {result['status']} - {result['detail']}")
                finally:
                    if session.handle and not connection.broken:
                        if last_request is not None:
                            threading.Event().wait(max(0.0, 1.0 - (time.monotonic() - last_request)))
                        connection.timeout = self.timeout
                        try:
                            session.close()
                        except (OSError, ValueError) as exc:
                            run.update(outcome='incomplete', stop_reason=f'Cleanup send failed: {exc}')
        except (OSError, ValueError, WriteStopped) as exc:
            previous = run['stop_reason']
            run.update(outcome='cancelled' if cancel.is_set() else 'incomplete',
                       stop_reason=f'{exc}; {previous}' if previous else str(exc))
        for result in results:
            if result['status'] == 'not_run':
                result['detail'] = run['stop_reason'] or 'Required session unavailable.'
        evidence = connection.exchanges
        run.update(
            completed_at_utc=datetime.now(timezone.utc).isoformat(),
            elapsed_ms=round((time.monotonic() - started) * 1000, 3),
            identities=[], attribute_values={}, consistency_observations=[], test_results=results,
            exchanges=evidence,
            device_state_unverified=any(item['write_attempted'] and not item['readback_verified'] for item in results),
            evidence_sha256=hashlib.sha256(json.dumps(evidence, sort_keys=True).encode('utf-8')).hexdigest(),
        )
        return run
