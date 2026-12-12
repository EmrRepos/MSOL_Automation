"""Observe operator-driven disconnect and reconnect cycles on a selected COM port."""

import threading
import time

from serial.tools import list_ports

from core.test_suite import refresh_device


CYCLES = 51
STAGE_TIMEOUT = 120
POLL_INTERVAL = 0.25


def run_reconnect_cycles(device, logger, use_hardware, cancel_event=None, phase_callback=None):
    cancel = cancel_event or threading.Event()
    port = str(device.get("port") or "")
    details = [
        "Physical disconnect/reconnect observations only; no device load or command acceptance is tested."
    ]

    def result(status, completed):
        logger(f"[{status}] Reconnect observations: {completed}/{CYCLES} cycles. {details[-1]}")
        return {
            "status": status, "passed": completed, "total": CYCLES,
            "details": details + [f"Completed reconnect cycles: {completed}/{CYCLES}"],
        }

    if not use_hardware:
        details.append("Hardware mode is required; no reconnects were observed.")
        return result("BLOCKED", 0)
    if not port or port == "N/A":
        details.append("A selected USB COM port is required to observe reconnects.")
        return result("BLOCKED", 0)
    if any(device.get(key) in (None, "", "N/A") for key in ("vid", "pid")):
        details.append("USB VID and PID are required to verify reconnect identity.")
        return result("BLOCKED", 0)
    if (device.get("serial") in (None, "", "N/A", "Unknown")
            and device.get("device_id") in (None, "", "N/A")):
        details.append("A serial number or hardware identity is required to verify reconnect identity.")
        return result("BLOCKED", 0)

    try:
        refresh_device(device)
    except ConnectionError as error:
        details.append(f"Initial device identity could not be verified: {error}")
        return result("BLOCKED", 0)

    for cycle in range(1, CYCLES + 1):
        for present in (False, True):
            action = "Reconnect" if present else "Disconnect"
            message = f"Cycle {cycle}/{CYCLES}: {action} {port} (timeout {STAGE_TIMEOUT}s)."
            logger(f"[INFO] {message}")
            if phase_callback:
                phase_callback(message)
            deadline = time.monotonic() + STAGE_TIMEOUT
            while True:
                if cancel.is_set():
                    details.append(f"Stopped during cycle {cycle}.")
                    return result("CANCELLED", cycle - 1)
                ports = [item for item in list_ports.comports() if item.device.upper() == port.upper()]
                if not present and not ports:
                    break
                if present and ports:
                    try:
                        refresh_device(device)
                    except ConnectionError as error:
                        details.append(f"Cycle {cycle}: reconnect identity verification failed: {error}")
                        return result("FAIL", cycle - 1)
                    break
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    details.append(f"Cycle {cycle}: timed out waiting for {action.lower()}.")
                    return result("FAIL", cycle - 1)
                cancel.wait(min(POLL_INTERVAL, remaining))
        logger(f"[PASS] Cycle {cycle}/{CYCLES}: disconnect and matching reconnect observed.")
    return result("PASS", CYCLES)
