"""Discover present Windows USB device nodes without requiring a COM port."""

import re
import sys


class USBDeviceManager:
    def __init__(self):
        self._known = set()
        self._first_scan = True

    @staticmethod
    def _enumerate():
        import wmi

        connection = wmi.WMI()
        devices = []
        rows = connection.fetch_as_lists(
            "Win32_PnPEntity", ("DeviceID", "Name", "Manufacturer", "PNPClass"), Present=True
        )
        for node_id, name, manufacturer, pnp_class in rows:
            device_id = str(node_id or "")
            if not device_id.upper().startswith("USB\\VID_"):
                continue
            parts = device_id.split("\\")
            if len(parts) != 3:
                continue
            hardware_id = parts[1]
            if re.search(r"&MI_[0-9A-F]{2}", hardware_id, re.IGNORECASE):
                continue
            vid = re.search(r"VID_([0-9A-F]{4})", hardware_id, re.IGNORECASE)
            pid = re.search(r"PID_([0-9A-F]{4})", hardware_id, re.IGNORECASE)
            if not vid or not pid:
                continue
            instance = parts[2]
            serial = instance if instance and "&" not in instance else "N/A"
            devices.append({
                "name": str(name or "USB device"),
                "vid": vid.group(1).upper(), "pid": pid.group(1).upper(),
                "serial": serial, "port": "N/A", "device_id": device_id,
                "selection_key": device_id, "discovery": "usb", "usb_backed": True,
                "manufacturer": str(manufacturer or "Unknown"),
                "usb_class": str(pnp_class or "Unknown"), "status": "Connected",
            })
        return sorted(devices, key=lambda device: device["selection_key"].upper())

    def list_devices(self):
        if sys.platform != "win32":
            raise RuntimeError("USB device discovery requires Windows.")
        import pythoncom

        pythoncom.CoInitialize()
        try:
            return self._enumerate()
        finally:
            pythoncom.CoUninitialize()

    def scan(self):
        devices = self.list_devices()
        current = {device["selection_key"].upper() for device in devices}
        new = set() if self._first_scan else current - self._known
        self._first_scan = False
        self._known = current
        return devices, [device for device in devices if device["selection_key"].upper() in new]


def refresh_usb_device(selected):
    """Require the selected PnP instance to remain present before and after I/O."""
    identifier = str(selected.get("device_id") or "").upper()
    if not identifier:
        raise ConnectionError("Selected USB device identity is unavailable.")
    devices = USBDeviceManager().list_devices()
    matches = [device for device in devices if device["device_id"].upper() == identifier]
    if len(matches) != 1:
        raise ConnectionError("Selected USB device is absent or ambiguous; reselect the device.")
    current = matches[0]
    if any(current[key] != selected.get(key) for key in ("vid", "pid", "serial")):
        raise ConnectionError("Selected USB device identity changed; reselect the device.")
    return current


def verify_unique_usb_serial(selected):
    """Reject descriptor access when Windows reports an ambiguous USB identity."""
    devices = USBDeviceManager().list_devices()
    matches = [
        device for device in devices
        if all(
            str(device.get(key, "")).casefold() == str(selected.get(key, "")).casefold()
            for key in ("vid", "pid", "serial")
        )
    ]
    if len(matches) != 1:
        raise ConnectionError("Selected USB VID, PID and serial are absent or ambiguous in Windows.")
