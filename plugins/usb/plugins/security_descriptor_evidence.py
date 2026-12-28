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


class FirmwareUpdateEvidence(InterfaceSecurityEvidence):
    name = "USB-03 - Unauthorized Firmware Update"
    interface_class = 0xFE
    interface_subclass = 0x01
    interface_label = "firmware-update (DFU)"
    limitation = (
        "A firmware-update interface does not prove an update can be performed without authorization; "
        "no firmware was sent and no update was attempted."
    )


class RuntimeFirmwareManipulationEvidence(InterfaceSecurityEvidence):
    name = "USB-23 - Runtime Firmware Manipulation via USB"
    interface_class = 0xFE
    interface_subclass = 0x01
    interface_label = "runtime firmware (DFU)"
    limitation = (
        "The presence of a DFU/runtime interface does not prove that firmware can be altered at runtime; "
        "no firmware write or manipulation was attempted."
    )


class SecureBootRecoveryEvidence(InterfaceSecurityEvidence):
    name = "USB-21 - Secure Boot Manipulation via USB Recovery Interface"
    interface_class = 0xFE
    interface_label = "DFU/recovery"
    limitation = (
        "A recovery/DFU interface does not prove that secure boot can be manipulated; "
        "no recovery-mode entry or boot-configuration change was attempted."
    )


class PersistentMalwareDeliveryEvidence(InterfaceSecurityEvidence):
    name = "USB-24 - Persistent Malware Delivery via USB"
    interface_class = 0x08
    interface_label = "mass-storage delivery"
    limitation = (
        "A mass-storage interface is a potential file-delivery surface; it does not prove that persistent "
        "content was or can be written. No data was written to the device."
    )


# Human-readable names for the standard USB interface classes a host binds a
# driver to. Used only to describe observed attack surface, never to claim a
# driver is exploitable.
_INTERFACE_CLASS_NAMES = {
    0x01: "Audio",
    0x02: "CDC control",
    0x03: "HID",
    0x05: "Physical",
    0x06: "Image",
    0x07: "Printer",
    0x08: "Mass storage",
    0x09: "Hub",
    0x0A: "CDC data",
    0x0B: "Smart card",
    0x0D: "Content security",
    0x0E: "Video",
    0x0F: "Personal healthcare",
    0xDC: "Diagnostic",
    0xE0: "Wireless controller",
    0xEF: "Miscellaneous",
    0xFE: "Application specific (e.g. DFU)",
    0xFF: "Vendor specific",
}


class DriverExploitationEvidence(DescriptorSecurityEvidence):
    name = "USB-02 - USB Driver Exploitation"

    def observations(self, info):
        if not info.get("interfaces_available"):
            return [
                "Interface descriptors unavailable; the host class drivers this device binds could not be enumerated.",
                "Driver exploitation was not verified; no driver was exercised.",
            ]
        classes = sorted({
            interface.get("bInterfaceClass")
            for interface in info.get("interfaces", [])
            if interface.get("bInterfaceClass") is not None
        })
        details = [
            "Observed interface class(es) the host loads a driver for: "
            + ", ".join(
                f"0x{value:02X} ({_INTERFACE_CLASS_NAMES.get(value, 'Unknown')})"
                for value in classes
            )
            + "."
        ]
        details.append(
            "Each bound class driver is attack surface on the host, not proof that any driver is vulnerable."
        )
        details.append(
            "Driver exploitation was not verified; no malformed driver interaction was performed."
        )
        return details


class DeviceImpersonationEvidence(DescriptorSecurityEvidence):
    name = "USB-04 - Device Impersonation"

    def observations(self, info):
        strings = info.get("strings", {})
        details = [
            "Device identity is self-asserted: the following values are reported by the device itself.",
            f"idVendor / idProduct: {info.get('idVendor')} / {info.get('idProduct')}.",
            f"Manufacturer string: {strings.get('manufacturer', '(unavailable)')}.",
            f"Product string: {strings.get('product', '(unavailable)')}.",
            f"Serial string: {strings.get('serial_number', '(unavailable)')}.",
            "USB identity and string descriptors can be set to any value by a device; matching an expected "
            "identity does not prove the device is genuine.",
            "Impersonation was not verified; confirming it requires an authenticity check the device does not offer here.",
        ]
        return details


class FirmwareDowngradeEvidence(DescriptorSecurityEvidence):
    name = "USB-22 - Firmware Downgrade Attack via USB"

    def observations(self, info):
        dfu_present = any(
            interface.get("bInterfaceClass") == 0xFE and interface.get("bInterfaceSubClass") == 0x01
            for interface in info.get("interfaces", [])
        ) if info.get("interfaces_available") else None
        details = [
            f"Observed firmware release (bcdDevice): {info.get('bcdDevice') or '(unavailable)'}.",
        ]
        if dfu_present is None:
            details.append("Interface descriptors unavailable; a firmware-update (DFU) interface could not be confirmed.")
        elif dfu_present:
            details.append("A firmware-update (DFU) interface is present in the active configuration.")
        else:
            details.append("No firmware-update (DFU) interface was observed in the active configuration.")
        details.append(
            "The firmware version is recorded only as evidence; no downgrade was attempted and no firmware was sent."
        )
        return details
