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
            "Security assessment blocked: attack behavior and the expected security policy have not been verified."
        )
        for detail in details:
            logger(f"[INFO] {detail}")
        return {"status": "BLOCKED", "passed": 0, "total": 1, "details": details}

    @staticmethod
    def _blocked(logger, reason):
        logger(f"[BLOCKED] {reason}")
        return {"status": "BLOCKED", "passed": 0, "total": 1, "details": [reason]}


class InterfaceSecurityEvidence(DescriptorSecurityEvidence):
    interface_class = None
    interface_subclass = None
    interface_label = ""
    limitation = ""

    def observations(self, info):
        if not info.get("interfaces_available"):
            return [f"Interface descriptors unavailable; {self.interface_label} exposure could not be assessed.",
                    self.limitation]
        matches = [
            interface for interface in info.get("interfaces", [])
            if interface.get("bInterfaceClass") == self.interface_class
            and (self.interface_subclass is None
                 or interface.get("bInterfaceSubClass") == self.interface_subclass)
        ]
        details = [
            f"Observed {len(matches)} {self.interface_label} interface descriptor(s) in the active configuration."
        ]
        details.extend(
            f"Interface {interface.get('bInterfaceNumber')}: "
            f"subclass {interface.get('bInterfaceSubClass')}, "
            f"protocol {interface.get('bInterfaceProtocol')}."
            for interface in matches
        )
        details.extend([
            "Other configurations and alternate settings may not be represented; absence is not proof of no exposure.",
            self.limitation,
        ])
        return details


class DFUEntryEvidence(InterfaceSecurityEvidence):
    name = "USB-25 - Unauthorized DFU Mode Entry"
    interface_class = 0xFE
    interface_subclass = 0x01
    interface_label = "DFU"
    limitation = "A DFU interface does not prove that DFU entry or firmware updates are authorized or unauthorized."
