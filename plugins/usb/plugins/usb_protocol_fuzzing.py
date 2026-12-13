"""Bounded standard USB control-request robustness observations."""

import errno
import threading

from core.hardware_helpers import get_usb_backend
from core.test_suite import refresh_device
from core.usb_device_manager import refresh_usb_device, verify_unique_usb_serial
from plugins.base import TestPlugin


class USBProtocolFuzzing(TestPlugin):
    name = "USB-08 - USB Protocol Fuzzing"
    request_limit = 100
    timeout_ms = 1000

    def execute(self, device, logger, use_hardware=False, cancel_event=None, phase_callback=None):
        cancel = cancel_event or threading.Event()
        details = []
        completed = 0
        responses = 0
        stalls = 0

        def finish(status, message):
            if completed:
                details.append(f"Attempted {completed}/{self.request_limit} invalid standard "
                               f"GET_DESCRIPTOR requests: {responses} responses, {stalls} reported stalls.")
            details.append(message)
            logger(f"[{status}] {message}")
            return {"status": status, "passed": 0, "total": completed, "details": details}

        if cancel.is_set():
            return finish("CANCELLED", "Fuzzing cancelled before device access.")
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

            for index in range(self.request_limit):
                if cancel.is_set():
                    return finish("CANCELLED", f"Stopped after {completed} fuzz requests.")
                refresh(device)
                verify_unique_usb_serial(device)
                if cancel.is_set():
                    return finish("CANCELLED", f"Stopped after {completed} fuzz requests.")
                request_index = index + 1
                if phase_callback:
                    phase_callback(f"USB fuzz request {index + 1}/{self.request_limit}")
                try:
                    response = usb_device.ctrl_transfer(0x80, 0x06, 0x0100, request_index, 18, timeout=self.timeout_ms)
                    completed += 1
                    responses += 1
                    logger(f"[INFO] Request {completed}: GET_DESCRIPTOR wValue=0x0100, "
                           f"wIndex=0x{request_index:04X}, wLength=18; response: "
                           f"{bytes(response).hex(' ') or '(empty)'}.")
                except usb.core.USBError as error:
                    completed += 1
                    if error.errno == errno.EPIPE or getattr(error, "backend_error_code", None) == -9:
                        stalls += 1
                        logger(f"[INFO] Request {completed}: GET_DESCRIPTOR wValue=0x0100, "
                               f"wIndex=0x{request_index:04X}, wLength=18; reported STALL: {error}")
                        continue
                    logger(f"[WARN] Request {completed}: GET_DESCRIPTOR wValue=0x0100, "
                           f"wIndex=0x{request_index:04X}, wLength=18; USB error: {error}")
                    return finish(
                        "BLOCKED", f"Stopped after {completed} fuzz requests due to a USB error: {error}"
                    )

            refresh(device)
            verify_unique_usb_serial(device)
            return finish(
                "BLOCKED", "Observations do not establish security or full USB protocol fuzzing coverage."
            )
        except (ConnectionError, KeyError, TypeError, ValueError, OSError, usb.core.USBError) as error:
            return finish("BLOCKED", f"USB fuzzing stopped: {error}")
        finally:
            if usb_device is not None:
                usb.util.dispose_resources(usb_device)
