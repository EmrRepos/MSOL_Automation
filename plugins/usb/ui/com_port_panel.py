# ui/com_port_panel.py

import sys
import threading

from PySide6.QtCore import QObject, Signal, Slot
from PySide6.QtWidgets import (
    QGroupBox,
    QVBoxLayout,
    QLabel,
    QComboBox,
    QPushButton
)

from core.com_port_manager import COMPortManager
from core.usb_device_manager import USBDeviceManager
from core.device_profile import create_discovered_profile


class _PortScanner(QObject):
    completed = Signal(object, str, str, int)
    profile_message = Signal(str)

    def __init__(self, manager, kind="COM ports"):
        super().__init__()
        self.manager = manager
        self.kind = kind
        self._profile_errors = set()

    def run(self, generation=0):
        result = None
        error = ""
        com_initialized = False
        try:
            if sys.platform == "win32":
                import pythoncom
                pythoncom.CoInitialize()
                com_initialized = True
            result = self.manager.scan()
            profile_errors = set()
            for device in result[0]:
                if device.get("discovery") == "usb":
                    continue
                try:
                    path = create_discovered_profile(device, logger=self.profile_message.emit)
                    if path:
                        self.profile_message.emit(
                            f"[INFO] Created command-free USB profile: {path}"
                        )
                except (OSError, ValueError) as ex:
                    message = (
                        f"[WARN] Could not create USB profile for "
                        f"{device.get('port', 'N/A')} "
                        f"({device.get('vid', 'N/A')}:{device.get('pid', 'N/A')}): {ex}"
                    )
                    profile_errors.add(message)
                    if message not in self._profile_errors:
                        self.profile_message.emit(message)
            self._profile_errors = profile_errors
        except Exception as ex:
            error = f"{type(ex).__name__}: {ex}"
        finally:
            if com_initialized:
                pythoncom.CoUninitialize()
        self.completed.emit(result, error, self.kind, generation)


class COMPortPanel(QGroupBox):
    """
    Manually scan for COM ports or USB devices and emit the selected record.
    """

    device_selected = Signal(dict)
    log_requested = Signal(str)

    def __init__(self):

        super().__init__("1. Select device")

        self.manager = COMPortManager()
        self.usb_manager = USBDeviceManager()
        self.devices = []
        self._scan_in_progress = set()
        self._accept_results = True
        self._scan_generation = 0
        self._scanners = {
            "COM ports": _PortScanner(self.manager, "COM ports"),
            "USB devices": _PortScanner(self.usb_manager, "USB devices"),
        }
        for scanner in self._scanners.values():
            scanner.completed.connect(self._scan_finished)
            scanner.profile_message.connect(self._profile_message)

        layout = QVBoxLayout()

        label = QLabel("Select device")
        label.setStyleSheet("font-weight:bold;")

        self.device_kind = QComboBox()
        self.device_kind.addItems(["COM ports", "USB devices"])
        self.device_kind.currentTextChanged.connect(self.change_device_kind)
        self.port_combo = QComboBox()
        self.port_combo.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
        self.port_combo.setMinimumContentsLength(12)
        self.port_combo.setToolTip("Connected COM ports or USB devices")

        self.refresh_btn = QPushButton("SCAN COM PORTS")
        self.refresh_btn.setToolTip("Re-scan for connected COM ports")

        self.status_lbl = QLabel("Click SCAN COM PORTS to find devices")
        self.status_lbl.setWordWrap(True)
        self.status_lbl.setStyleSheet("color:#555;")
        self.selected_lbl = QLabel("Selected device: none")
        self.selected_lbl.setWordWrap(True)

        layout.addWidget(label)
        layout.addWidget(self.device_kind)
        layout.addWidget(self.port_combo)
        layout.addWidget(self.refresh_btn)
        layout.addWidget(self.status_lbl)
        layout.addWidget(self.selected_lbl)

        self.setLayout(layout)

        self.refresh_btn.clicked.connect(self.refresh_ports)
        self.port_combo.currentIndexChanged.connect(
            self.on_port_selected
        )

    def stop_scanning(self):
        self._accept_results = False

    def refresh_ports(self):

        kind = self.device_kind.currentText()
        if kind in self._scan_in_progress or not self._accept_results:
            return

        self._scan_in_progress.add(kind)
        self.refresh_btn.setEnabled(False)
        self.status_lbl.setText(
            "Scanning USB devices..." if kind == "USB devices"
            else "Scanning COM ports..."
        )
        # A daemon scan cannot hold up window closure if a Windows driver hangs.
        threading.Thread(
            target=self._scanners[kind].run,
            args=(self._scan_generation,),
            name=f"{kind}-scan",
            daemon=True,
        ).start()

    @Slot(object, str, str, int)
    def _scan_finished(self, result, error, kind, generation):
        self._scan_in_progress.discard(kind)
        if not self._accept_results:
            return
        current_kind = self.device_kind.currentText()
        self.refresh_btn.setEnabled(current_kind not in self._scan_in_progress)
        label = "USB device" if kind == "USB devices" else "COM port"
        if kind != current_kind or generation != self._scan_generation:
            if error:
                self.log_requested.emit(f"[FAIL] {label} scan error: {error}")
            if kind == current_kind:
                self.status_lbl.setText(
                    "Previous scan failed; click scan to retry." if error
                    else "Previous scan finished; click scan to refresh."
                )
            return
        if error:
            self.status_lbl.setText(f"{label} scan failed; retry available")
            self.log_requested.emit(f"[FAIL] {label} scan error: {error}")
            return
        self._apply_scan(result, True)

    def change_device_kind(self, kind):
        self._scan_generation += 1
        self.devices = []
        self.port_combo.clear()
        self.selected_lbl.setText("Selected device: none")
        self.device_selected.emit({})
        usb = kind == "USB devices"
        self.refresh_btn.setText("SCAN USB DEVICES" if usb else "SCAN COM PORTS")
        self.refresh_btn.setToolTip("Re-scan for connected USB devices" if usb else "Re-scan for connected COM ports")
        self.refresh_btn.setEnabled(kind not in self._scan_in_progress)
        self.status_lbl.setText(
            "Previous scan is still finishing." if kind in self._scan_in_progress
            else f"Click {self.refresh_btn.text()} to find devices"
        )

    @Slot(str)
    def _profile_message(self, message):
        if self._accept_results:
            self.log_requested.emit(message)

    def _apply_scan(self, result, announce_all):
        try:
            previous = {d.get("selection_key", d.get("port")) for d in self.devices}
            previous_device = self.current_device()
            selected = previous_device.get("selection_key", previous_device.get("port"))

            ports, new_ports = result

            removed = sorted(
                p for p in previous
                if p and p not in {d.get("selection_key", d["port"]) for d in ports}
            )

            for port in removed:
                self.log_requested.emit(
                    f"[WARN] {'USB device' if self.device_kind.currentText() == 'USB devices' else 'COM Port'} Disconnected : {port}"
                )

            changed = (
                [d.get("selection_key", d.get("port")) for d in ports]
                != [d.get("selection_key", d.get("port")) for d in self.devices]
            )

            self.devices = ports

            if changed:
                self.port_combo.blockSignals(True)
                self.port_combo.clear()
                self.port_combo.addItems([
                    f"{d['name']} ({d['vid']}:{d['pid']}) - {d['device_id']}"
                    if d.get("discovery") == "usb" else d["port"]
                    for d in ports
                ])
                self.port_combo.blockSignals(False)

            if ports:
                self.status_lbl.setText(
                    f"{len(ports)} {'USB device(s)' if self.device_kind.currentText() == 'USB devices' else 'COM port(s)'} detected"
                )
            else:
                self.status_lbl.setText(
                    "No USB devices detected" if self.device_kind.currentText() == "USB devices"
                    else "No COM ports detected"
                )
                self.selected_lbl.setText("Selected device: none")
                self.device_selected.emit({})

            for dev in new_ports:
                self.log_requested.emit(
                    f"[INFO] New {'USB device' if dev.get('discovery') == 'usb' else 'COM Port'} Detected : "
                    f"{dev.get('selection_key', dev['port'])}"
                )
                self.describe_device(dev)

            if not ports:
                return

            # Keep the user's choice while it remains connected.
            keys = [d.get("selection_key", d["port"]) for d in ports]
            target = selected if selected in keys else keys[0]
            index = keys.index(target)

            if index >= 0 and index != self.port_combo.currentIndex():
                self.port_combo.setCurrentIndex(index)
            elif changed or announce_all or self.current_device() != previous_device:
                self.on_port_selected()

        except Exception as ex:
            self.log_requested.emit(
                f"[FAIL] COM port scan error: {ex}"
            )

    def current_device(self):

        index = self.port_combo.currentIndex()

        if index < 0 or index >= len(self.devices):
            return {}

        return self.devices[index]

    def on_port_selected(self):

        device = self.current_device()

        if not device:
            return

        usb_device = device.get("discovery") == "usb"
        identity = device.get("device_id") if usb_device else device.get("port", "N/A")
        self.port_combo.setToolTip(str(identity))
        display_identity = "USB device" if usb_device else identity
        self.selected_lbl.setText(
            f"Selected: {display_identity} - {device.get('name', 'Unknown')}\n"
            f"VID: {device.get('vid', 'N/A')}  PID: {device.get('pid', 'N/A')}  "
            f"Serial: {device.get('serial', 'N/A')}"
        )
        self.device_selected.emit(device)
        if device.get("discovery") == "usb":
            self.log_requested.emit(f"[INFO] Selected USB device: {device['device_id']}")
        else:
            self.log_requested.emit(f"[INFO] Selected COM port: {device.get('port', 'N/A')}")
        self.describe_device(device)

    def describe_device(self, device):
        """Print the full device record for a COM port to the event log."""

        emit = self.log_requested.emit

        emit("--------------------------------")
        emit(f"[INFO] Device : {device.get('name', 'Unknown')}")
        emit(f"Device Name : {device.get('name', 'Unknown')}")
        emit(f"VID         : {device.get('vid', 'N/A')}")
        emit(f"PID         : {device.get('pid', 'N/A')}")
        emit(f"USB Class   : {device.get('usb_class', 'N/A')}")
        emit(f"Sub Class   : {device.get('subclass', 'N/A')}")
        emit(f"Port        : {device.get('port', 'N/A')}")
        emit(f"Protocol    : {device.get('protocol', 'N/A')}")
        emit("--------------------------------")

        if not device.get("usb_backed", True):
            emit(
                "[WARN] This is not a USB serial port "
                "(no USB descriptors available); "
                "USB-specific checks will not apply."
            )
