"""Bounded malformed standard USB descriptor-request robustness observations.

USB-07 sends a small, fixed set of deliberately malformed standard
GET_DESCRIPTOR control requests (invalid descriptor types, out-of-range string
indices and oversized ``wLength`` values) and records how the device or host
responds. Like :class:`plugins.usb_protocol_fuzzing.USBProtocolFuzzing`, it is
an active hardware probe gated behind Hardware mode, a verifiable unique USB
serial number and a compatible libusb backend, and it re-verifies device
identity before every request so it never talks to the wrong device.

Responses and stalls are evidence only. The outcome stays BLOCKED because this
bounded probe cannot establish descriptor-parsing security or comprehensive
fuzzing coverage. It can disrupt the device, so use an authorized lab device.
"""

import errno
import threading

from core.hardware_helpers import get_usb_backend
from core.test_suite import refresh_device
from core.usb_device_manager import refresh_usb_device, verify_unique_usb_serial
from plugins.base import TestPlugin

# (description, bmRequestType, bRequest, wValue, wIndex, wLength)
MALFORMED_REQUESTS = (
    ("Reserved descriptor type 0x00", 0x80, 0x06, 0x0000, 0, 18),
    ("Unknown descriptor type 0x09", 0x80, 0x06, 0x0900, 0, 18),
    ("Unknown descriptor type 0x10", 0x80, 0x06, 0x1000, 0, 18),
    ("Reserved descriptor type 0xFF", 0x80, 0x06, 0xFF00, 0, 18),
    ("Device descriptor, out-of-range index", 0x80, 0x06, 0x0100, 0xFFFF, 18),
    ("String descriptor, out-of-range index 0xFF", 0x80, 0x06, 0x03FF, 0, 255),
    ("Configuration descriptor, out-of-range index 0x7F", 0x80, 0x06, 0x027F, 0, 9),
    ("Device descriptor, oversized wLength 0xFFFF", 0x80, 0x06, 0x0100, 0, 0xFFFF),
    ("Configuration descriptor, oversized wLength 0xFFFF", 0x80, 0x06, 0x0200, 0, 0xFFFF),
    ("String descriptor, oversized wLength 0xFFFF", 0x80, 0x06, 0x0300, 0, 0xFFFF),
    ("Device descriptor, zero wLength", 0x80, 0x06, 0x0100, 0, 0),
    ("Device qualifier (full-speed-only device)", 0x80, 0x06, 0x0600, 0, 10),
)


class MalformedDescriptorInjection(TestPlugin):
    name = "USB-07 - Malformed USB Descriptor Injection"
    timeout_ms = 1000

    def execute(self, device, logger, use_hardware=False, cancel_event=None, phase_callback=None):
        cancel = cancel_event or threading.Event()
        request_count = len(MALFORMED_REQUESTS)
        details = []
        completed = 0
        responses = 0
        stalls = 0

        def finish(status, message):
            if completed:
                details.append(
                    f"Attempted {completed}/{request_count} malformed GET_DESCRIPTOR requests: "
                    f"{responses} responses, {stalls} reported stalls."
                )
            details.append(message)
            logger(f"[{status}] {message}")
            return {"status": status, "passed": 0, "total": completed, "details": details}

        if cancel.is_set():
            return finish("CANCELLED", "Malformed descriptor probe cancelled before device access.")
        if not use_hardware:
            return finish("BLOCKED", "Hardware mode is required for live USB control requests.")
        if not device.get("usb_backed", True):
            return finish("BLOCKED", "The selected serial port is not a USB device.")
        serial = str(device.get("serial") or "").strip()
        if not serial or serial.upper() in ("N/A", "UNKNOWN"):
            return finish("BLOCKED", "A verifiable USB serial number is required.")

        try:
            import usb.core
            import usb.util
        except ImportError as error:
            return finish("BLOCKED", f"PyUSB is unavailable: {error}")

        refresh = refresh_usb_device if device.get("discovery") == "usb" else refresh_device
        usb_device = None
        try:
            refresh(device)
            verify_unique_usb_serial(device)
            backend = get_usb_backend()
            if backend is None:
                return finish("BLOCKED", "A compatible libusb backend is unavailable.")
            found = usb.core.find(
                find_all=True, idVendor=int(device["vid"], 16),
                idProduct=int(device["pid"], 16), backend=backend,
            )
            if found is None or isinstance(found, usb.core.Device):
                return finish("BLOCKED", "USB enumeration did not return a device collection.")
            matches = list(found)
            if len(matches) != 1 or not isinstance(matches[0], usb.core.Device):
                return finish("BLOCKED", "Exactly one matching USB VID/PID device is required.")
            usb_device = matches[0]
            if not usb_device.iSerialNumber or usb.util.get_string(usb_device, usb_device.iSerialNumber) != serial:
                return finish("BLOCKED", "USB descriptor serial is unavailable or does not match the selected device.")
            refresh(device)
            verify_unique_usb_serial(device)

            for index, (description, request_type, request, value, windex, length) in enumerate(MALFORMED_REQUESTS):
                if cancel.is_set():
                    return finish("CANCELLED", f"Stopped after {completed} malformed requests.")
                refresh(device)
                verify_unique_usb_serial(device)
                if cancel.is_set():
                    return finish("CANCELLED", f"Stopped after {completed} malformed requests.")
                if phase_callback:
                    phase_callback(f"Malformed descriptor request {index + 1}/{request_count}")
                label = (
                    f"{description}: bmRequestType=0x{request_type:02X}, bRequest=0x{request:02X}, "
                    f"wValue=0x{value:04X}, wIndex=0x{windex:04X}, wLength={length}"
                )
                try:
                    response = usb_device.ctrl_transfer(request_type, request, value, windex, length,
                                                        timeout=self.timeout_ms)
                    completed += 1
                    responses += 1
                    logger(f"[INFO] Request {completed}: {label}; response: "
                           f"{bytes(response).hex(' ') or '(empty)'}.")
                except usb.core.USBError as error:
                    completed += 1
                    if error.errno == errno.EPIPE or getattr(error, "backend_error_code", None) == -9:
                        stalls += 1
                        logger(f"[INFO] Request {completed}: {label}; reported STALL: {error}")
                        continue
                    logger(f"[WARN] Request {completed}: {label}; USB error: {error}")
                    return finish(
                        "BLOCKED", f"Stopped after {completed} malformed requests due to a USB error: {error}"
                    )

            refresh(device)
            verify_unique_usb_serial(device)
            return finish(
                "BLOCKED",
                "Observations do not establish descriptor-parsing security or full malformed-descriptor coverage.",
            )
        except (ConnectionError, KeyError, TypeError, ValueError, OSError, usb.core.USBError) as error:
            return finish("BLOCKED", f"Malformed descriptor probe stopped: {error}")
        finally:
            if usb_device is not None:
                usb.util.dispose_resources(usb_device)
