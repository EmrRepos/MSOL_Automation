"""Read-only evidence collection for selected USB security cases."""

from core.hardware_helpers import read_descriptors
from core.test_suite import refresh_device
from core.usb_device_manager import refresh_usb_device, verify_unique_usb_serial
from plugins.base import TestPlugin


class DescriptorSecurityEvidence(TestPlugin):
    """Collect observations without claiming a security policy was verified."""

    def execute(self, device, logger, use_hardware=False):
        if not use_hardware:
            return self._blocked(logger, "Enable Hardware mode to collect live descriptor evidence.")
        if not device.get("usb_backed", True):
            return self._blocked(logger, "The selected serial port is not a USB device.")
        serial = str(device.get("serial") or "").strip()
        if not serial or serial.upper() in ("N/A", "UNKNOWN"):
            return self._blocked(
                logger, "A verifiable USB serial number is required to match descriptor evidence to the selected device."
            )
        refresh = refresh_usb_device if device.get("discovery") == "usb" else refresh_device
        try:
            refresh(device)
            verify_unique_usb_serial(device)
        except ConnectionError as error:
            return self._blocked(logger, str(error))

        descriptor_log = []
        ok, info = read_descriptors(
            device.get("vid"), device.get("pid"), descriptor_log.append, require_unique=True
        )
        if not ok:
            return self._blocked(logger, f"Live USB descriptor access unavailable: {info}")
        observed_serial = info.get("strings", {}).get("serial_number")
        if observed_serial != serial:
            return self._blocked(
                logger, "The USB descriptor serial is unavailable or does not match the selected device."
            )
        try:
            refresh(device)
            verify_unique_usb_serial(device)
        except ConnectionError as error:
            return self._blocked(logger, str(error))

        for line in descriptor_log:
            logger(line)
        details = self.observations(info)
        details.append(
            "Security assessment blocked: the expected authorization and exposure policy has not been supplied."
        )
        for detail in details:
            logger(f"[INFO] {detail}")
        return {"status": "BLOCKED", "passed": 0, "total": 1, "details": details}

    @staticmethod
    def _blocked(logger, reason):
        logger(f"[BLOCKED] {reason}")
        return {"status": "BLOCKED", "passed": 0, "total": 1, "details": [reason]}


class DescriptorDisclosureEvidence(DescriptorSecurityEvidence):
    name = "USB-12 - Information Disclosure via USB Descriptors"

    def observations(self, info):
        fields = sorted(info.get("strings", {}))
        return [
            "Observed USB string descriptor fields: " + (", ".join(fields) if fields else "none"),
            "Observed string values are recorded in the diagnostic log; missing fields are not proof of absence.",
        ]


class EnumerationSecurityEvidence(DescriptorSecurityEvidence):
    name = "USB-13 - USB Device Enumeration"

    def observations(self, info):
        return [
            f"Selected USB device enumerated: VID {info.get('idVendor')}, PID {info.get('idProduct')}.",
            "Enumeration confirms exposure to this host, not whether the host was authorized.",
        ]


class EndpointExposureEvidence(DescriptorSecurityEvidence):
    name = "USB-14 - Excessive Endpoint Exposure"

    def observations(self, info):
        if not info.get("interfaces_available"):
            return ["Interface descriptors were unavailable; endpoint exposure could not be assessed."]
        interfaces = info.get("interfaces", [])
        endpoints = sum(len(interface.get("endpoints", [])) for interface in interfaces)
        return [
            f"Observed {len(interfaces)} interface descriptor(s) and {endpoints} endpoint descriptor(s).",
            "Endpoint enumeration may be incomplete; a count alone does not establish excessive exposure.",
        ]
