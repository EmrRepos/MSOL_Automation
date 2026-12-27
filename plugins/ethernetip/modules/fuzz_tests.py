import hashlib
import json
import struct
import threading
import time
from collections.abc import Callable
from datetime import datetime, timezone

from core.cip import parse_rr_data
from core.connection import EIPConnection, EncapsulationStatus
from core.session import SessionManager
from modules.discovery import LIST_IDENTITY, validate_target


FUZZ_CASES = (
    ('FUZ-01', 'CIP class boundary', bytes.fromhex('0e042100ffff24013001')),
    ('FUZ-02', 'CIP instance boundary', bytes.fromhex('0e0420012500ffff3001')),
    ('FUZ-03', 'CIP attribute boundary', bytes.fromhex('0e04200124013100ffff')),
    ('FUZ-04', 'CIP path length mismatch', bytes.fromhex('0e04200124013001')),
)

NEGATIVE_CASES = (
    ('FUZ-05', 'Invalid encapsulation command', b''),
    ('FUZ-06', 'Nonzero encapsulation options', b''),
    ('FUZ-08', 'Unregistered session handle reuse', b''),
    ('FUZ-07', 'Incomplete encapsulation payload', b''),
)
ALL_FUZZ_CASES = FUZZ_CASES + NEGATIVE_CASES
NEGATIVE_CASE_IDS = frozenset(identifier for identifier, _, _ in NEGATIVE_CASES)


class FuzzStopped(Exception):
    pass


def check_device_response(target: str, timeout: float, cancel: threading.Event,
                          evidence: list[dict]) -> dict:
    """Send one ListIdentity on a new connection after a missing reply; never retry."""
    start = len(evidence)
    if cancel.wait(1.0) or cancel.is_set():
        return {'status': 'not_run', 'detail': 'Cancelled before the device check.', 'exchange_indices': []}
    connection = EIPConnection(target, timeout)
    connection.exchanges = evidence
    try:
        with connection:
            connection.exchange(LIST_IDENTITY)
        status, detail = 'responsive', 'Device then answered ListIdentity on a new connection.'
    except EncapsulationStatus as exc:
        status, detail = 'responsive', f'Device then answered on a new connection: {exc}'
    except (OSError, ValueError) as exc:
        if any(exchange['response_hex'] for exchange in evidence[start:]):
            status, detail = 'inconclusive', f'Device then sent an incomplete or unexpected reply: {exc}'
        else:
            status, detail = 'unresponsive', f'Device then gave no reply to ListIdentity on a new connection: {exc}'
    return {'status': status, 'detail': detail, 'exchange_indices': list(range(start, len(evidence)))}


def record_cip_response(result: dict, response: bytes, detail: str) -> None:
    cip = parse_rr_data(response)
    result.update(status='observed', detail=detail, general_status=f'0x{cip.general_status:02X}',
                  additional_status=list(cip.additional_status), data_hex=cip.data.hex())


class FuzzTestRunner:
    def __init__(self, timeout: float = 3.0) -> None:
        if not 0.2 <= timeout <= 5.0:
            raise ValueError('Timeout must be between 0.2 and 5 seconds.')
        self.timeout = timeout

    def run(self, target: str, operator: str, authorized: bool = False,
            cancel: threading.Event | None = None, *, fuzz_authorized: bool = False,
            progress: Callable[[str], None] | None = None, case_id: str | None = None,
            case_ids: tuple[str, ...] | None = None) -> dict:
        target = validate_target(target)
        if not authorized or not fuzz_authorized or not operator.strip():
            raise ValueError('Fuzz tests require separate fuzz authorization and an operator/scope reference.')
        if case_id is not None and case_ids is not None:
            raise ValueError('Specify either case_id or case_ids, not both.')
        selected = (case_id,) if case_id is not None else case_ids
        if selected is not None:
            valid = {identifier for identifier, _, _ in ALL_FUZZ_CASES}
            if not selected or len(set(selected)) != len(selected) or not set(selected).issubset(valid):
                raise ValueError('Select one or more distinct executable fuzz tests.')
        selected_set = set(selected) if selected is not None else None
        chosen = [case for case in ALL_FUZZ_CASES if case[0] in selected_set] if selected_set else list(FUZZ_CASES)
        cip_cases = [case for case in chosen if case[0] not in NEGATIVE_CASE_IDS]
        negative_cases = [case for case in chosen if case[0] in NEGATIVE_CASE_IDS]
        needs_session = bool(cip_cases) or any(identifier == 'FUZ-08' for identifier, _, _ in negative_cases)
        # Every wait is bounded, so a slow but working device can finish and still be cleaned up.
        budget = max(60.0, 1.0 + (len(cip_cases) + 3) * (self.timeout + 1.0)
                     + len(negative_cases) * (4 * self.timeout + 2.0))
        cancel = cancel if cancel is not None else threading.Event()
        started = time.monotonic()
        deadline = started + budget
        evidence: list[dict] = []
        stop_reasons: list[str] = []
        results = {identifier: {'id': identifier, 'title': title, 'status': 'not_run',
                                'detail': 'Not reached.', 'exchange_indices': []}
                   for identifier, title, _ in (ALL_FUZZ_CASES if selected_set else FUZZ_CASES)}
        run = {
            'suite': 'bounded-cip-fuzz-v1', 'target': target, 'operator': operator.strip(),
            'authorization_attested': True, 'fuzz_authorization_attested': True,
            'selected_case': selected[0] if selected and len(selected) == 1 else None,
            'selected_cases': list(selected) if selected is not None else None,
            'started_at_utc': datetime.now(timezone.utc).isoformat(),
            'outcome': 'completed', 'stop_reason': None,
            'limits': {'max_requests': 30, 'max_sessions': 1, 'max_payload_bytes': 16384,
                       'max_connections': int(needs_session) + 2 * len(negative_cases) + int(bool(cip_cases)),
                       'request_timeout_seconds': self.timeout, 'minimum_request_interval_seconds': 1.0,
                       'work_budget_seconds': budget, 'cleanup_send_budget_seconds': self.timeout,
                       'automatic_retries': 0},
            'device_checks': [],
        }
        last_request = None

        def report_progress(message: str) -> None:
            if progress:
                progress(message)

        def open_connection() -> EIPConnection:
            connection = EIPConnection(target, self.timeout)
            connection.exchanges = evidence
            return connection

        def before_request() -> None:
            if cancel.is_set():
                raise FuzzStopped('Cancelled by operator; no further test requests sent.')
            now = time.monotonic()
            delay = 0 if last_request is None else max(0.0, 1.0 - (now - last_request))
            if delay and cancel.wait(delay):
                raise FuzzStopped('Cancelled by operator; no further test requests sent.')
            if time.monotonic() + self.timeout > deadline:
                raise FuzzStopped(f'{budget:g}-second work budget reached.')

        def check_device(result: dict) -> str:
            nonlocal last_request
            report_progress(f"Checking whether the device still responds after {result['id']}.")
            check = check_device_response(target, self.timeout, cancel, evidence)
            last_request = time.monotonic()
            run['device_checks'].append({'after_case': result['id'], **check})
            result['detail'] += f" {check['detail']}"
            if check['status'] == 'unresponsive':
                result['status'] = 'device_unresponsive'
                stop_reasons.append(f"Device did not respond after {result['id']}. Inspect it before further testing.")
            return check['status']

        def run_session_cases() -> int:
            """Run the CIP cases in one session and return its unregistered handle."""
            nonlocal last_request
            connection = open_connection()
            session = SessionManager(connection)
            faulted_result = None
            try:
                with connection:
                    try:
                        before_request()
                        report_progress('Registering session for fuzz tests.')
                        try:
                            handle = session.register()
                        finally:
                            last_request = time.monotonic()
                        for identifier, title, request in cip_cases:
                            before_request()
                            result = results[identifier]
                            report_progress(f'{identifier}: starting {title}')
                            index = len(evidence)
                            try:
                                payload = struct.pack('<IHHHHHH', 0, 0, 2, 0, 0, 0x00B2, len(request)) + request
                                _, response = connection.exchange(0x006F, payload, session.handle)
                                record_cip_response(result, response,
                                                    'Response observed; compare status and device behavior with its specification.')
                            except (OSError, ValueError) as exc:
                                rejected = isinstance(exc, EncapsulationStatus)
                                result.update(status='inconclusive' if rejected or connection.broken else 'protocol_anomaly',
                                              detail=str(exc))
                                if connection.broken:
                                    faulted_result = result
                                raise
                            finally:
                                last_request = time.monotonic()
                                result['exchange_indices'] = list(range(index, len(evidence)))
                                report_progress(f"{identifier}: {result['status']} - {result['detail']}")
                        if cancel.is_set():
                            raise FuzzStopped('Cancelled by operator; no further test requests sent.')
                    finally:
                        if session.handle and connection.broken:
                            stop_reasons.append('Socket closed without UnregisterSession; '
                                                'remote session cleanup is unverified.')
                        elif session.handle:
                            report_progress('Attempting session cleanup.')
                            threading.Event().wait(max(0.0, 1.0 - (time.monotonic() - last_request)))
                            try:
                                session.close()
                            except (OSError, ValueError) as exc:
                                stop_reasons.append(f'Cleanup send failed: {exc}')
                            last_request = time.monotonic()
            finally:
                # The faulted socket is closed first so it cannot occupy a device connection slot.
                if faulted_result is not None:
                    check_device(faulted_result)
                    report_progress(f"{faulted_result['id']}: {faulted_result['status']} - {faulted_result['detail']}")
            return handle

        def run_negative_case(identifier: str, title: str, stale_handle: int) -> None:
            """Use a separate connection: devices may discard these requests or close the stream."""
            nonlocal last_request
            before_request()
            result = results[identifier]
            report_progress(f'{identifier}: starting {title}')
            index = len(evidence)
            connection = open_connection()
            try:
                with connection:
                    _, response = connection.exchange_negative(identifier, stale_handle)
                detail = ('Response observed; verify whether the request was accepted and '
                          'compare with the device specification. Not an authentication verdict.')
                if identifier == 'FUZ-08':
                    record_cip_response(result, response, detail)
                result.update(status='observed', detail=detail, encapsulation_status='0x00000000')
            except EncapsulationStatus as exc:
                result.update(status='observed', encapsulation_status=f'0x{exc.status:08X}',
                              detail='Encapsulation rejection observed; review against the device specification.')
            except (OSError, ValueError) as exc:
                if len(evidence) == index:
                    result.update(status='inconclusive', detail=f'Could not connect; no test request was sent. {exc}')
                    raise FuzzStopped(f"{identifier}: {result['detail']}") from exc
                result.update(status='inconclusive' if connection.broken else 'protocol_anomaly', detail=str(exc))
                if not connection.broken:
                    raise
                result['detail'] = f'No complete valid reply: {exc}'
                last_request = time.monotonic()
                if check_device(result) != 'responsive' or evidence[index]['response_hex']:
                    raise
                result.update(status='observed', no_reply=True,
                              detail='No reply to this request; the device discarded it or closed the connection, and still '
                                     'answered ListIdentity afterwards. Compare with the device specification.')
            finally:
                last_request = time.monotonic()
                result['exchange_indices'] = [index] if len(evidence) > index else []
                report_progress(f"{identifier}: {result['status']} - {result['detail']}")

        try:
            if cancel.is_set():
                raise FuzzStopped('Cancelled before connecting.')
            stale_handle = run_session_cases() if needs_session else 0
            if not stop_reasons:
                for identifier, title, _ in negative_cases:
                    run_negative_case(identifier, title, stale_handle)
                if cancel.is_set():
                    raise FuzzStopped('Cancelled by operator; no further test requests sent.')
        except (FuzzStopped, OSError, ValueError) as exc:
            stop_reasons.insert(0, str(exc))
        if stop_reasons:
            run['outcome'] = 'cancelled' if cancel.is_set() else 'incomplete'
            run['stop_reason'] = '; '.join(stop_reasons)
        chosen_ids = {identifier for identifier, _, _ in chosen}
        for result in results.values():
            if result['status'] == 'not_run':
                result['detail'] = ('Not selected for this run.' if result['id'] not in chosen_ids else
                                    run['stop_reason'] or 'Dependency unavailable or no session was established.')
        run.update(completed_at_utc=datetime.now(timezone.utc).isoformat(),
                   elapsed_ms=round((time.monotonic() - started) * 1000, 3),
                   identities=[], attribute_values={}, test_results=list(results.values()), consistency_observations=[],
                   exchanges=evidence,
                   evidence_sha256=hashlib.sha256(json.dumps(evidence, sort_keys=True).encode('utf-8')).hexdigest())
        return run
