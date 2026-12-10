from dataclasses import dataclass
from datetime import datetime, timezone


@dataclass
class _MemoryScratchAttribute:
    value: int = 10
    locked: bool = False
    broken_lock: bool = False
    ignore_write: bool = False
    reject_restore: bool = False

    def read(self) -> int:
        return self.value

    def write(self, value: int) -> None:
        if type(value) is not int or not 0 <= value <= 65535:
            raise ValueError('Simulated scratch attribute requires an unsigned 16-bit integer.')
        if self.locked and not self.broken_lock:
            raise PermissionError('Simulated write protection denied the write.')
        if self.reject_restore and self.value != 10 and value == 10:
            raise PermissionError('Simulated restoration was denied.')
        if not self.ignore_write:
            self.value = value


def _exercise(identifier: str, title: str, device: _MemoryScratchAttribute,
              expected_access: str) -> dict:
    original = device.read()
    test_value = 11
    trace = [f'Read original scratch value: {original}']
    assessment = 'matches_expectation'
    write_status = 'accepted'
    restoration = 'not_needed'
    try:
        try:
            device.write(test_value)
        except PermissionError as exc:
            write_status = 'denied'
            trace.append(str(exc))
        observed = device.read()
        trace.append(f'Write result: {write_status}; read-back value: {observed}')
        if expected_access == 'deny' and (write_status == 'accepted' or observed != original):
            assessment = 'policy_violation'
        elif expected_access == 'allow' and (write_status != 'accepted' or observed != test_value):
            assessment = 'verification_failed'
    finally:
        if device.read() != original:
            try:
                device.write(original)
            except PermissionError as exc:
                restoration = 'failed'
                trace.append(str(exc))
            else:
                restoration = 'verified' if device.read() == original else 'failed'
            trace.append(f'Restoration: {restoration}; final scratch value: {device.read()}')
    return {
        'id': identifier, 'title': title, 'expected_access': expected_access,
        'assessment': assessment, 'write_status': write_status,
        'original_value': original, 'test_value': test_value,
        'observed_value': observed, 'final_value': device.read(), 'restoration': restoration,
        'outcome': 'restoration_failed' if restoration == 'failed' else assessment,
        'trace': trace,
    }


def run_write_simulation() -> dict:
    """Run fixed in-memory examples. There is deliberately no target or transport parameter."""
    scenarios = (
        ('SIM-WRITE-01', 'Permitted scratch write and verified restoration',
         _MemoryScratchAttribute(), 'allow'),
        ('SIM-WRITE-02', 'Write protection denies a scratch write',
         _MemoryScratchAttribute(locked=True), 'deny'),
        ('SIM-WRITE-03', 'Deliberately broken write protection',
         _MemoryScratchAttribute(locked=True, broken_lock=True), 'deny'),
        ('SIM-WRITE-04', 'Acknowledged write silently ignored',
         _MemoryScratchAttribute(ignore_write=True), 'allow'),
        ('SIM-WRITE-05', 'Restoration failure must remain visible',
         _MemoryScratchAttribute(reject_restore=True), 'allow'),
    )
    started = datetime.now(timezone.utc).isoformat()
    results = [_exercise(*scenario) for scenario in scenarios]
    return {
        'mode': 'offline_write_simulation', 'synthetic': True, 'network_requests': 0,
        'started_at_utc': started, 'completed_at_utc': datetime.now(timezone.utc).isoformat(),
        'notice': 'SYNTHETIC SIMULATION ONLY - deliberately includes defective behavior. '
                  'No real device is contacted or assessed. No CIP packets or live write operations are implemented.',
        'scope': 'Fixed in-memory scratch integer only; no mapping to any vendor object, register or process output.',
        'results': results,
    }
