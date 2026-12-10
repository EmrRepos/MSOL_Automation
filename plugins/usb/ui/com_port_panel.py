# ui/com_port_panel.py

import sys
import threading

from PySide6.QtCore import QObject, Signal, Slot, QTimer
from PySide6.QtWidgets import (
    QGroupBox,
    QVBoxLayout,
    QLabel,
    QComboBox,
    QPushButton
)

from core.com_port_manager import COMPortManager
from core.device_profile import create_discovered_profile


class _PortScanner(QObject):
    completed = Signal(object, str)
    profile_message = Signal(str)

    def __init__(self, manager):
        super().__init__()
        self.manager = manager
        self._profile_errors = set()

    def run(self):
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
        self.completed.emit(result, error)


class COMPortPanel(QGroupBox):
    """
    COM-port selector.

    Polls for serial ports, announces newly connected ones on the live event
    log, and emits the selected port's device record for the test runner.
    """

    device_selected = Signal(dict)
    log_requested = Signal(str)

    POLL_INTERVAL_MS = 2000

    def __init__(self):

        super().__init__("COM PORT")

        self.manager = COMPortManager()
        self.devices = []
        self._scan_in_progress = False
        self._accept_results = True
        self._announce_all = False
        self._scanner = _PortScanner(self.manager)
        self._scanner.completed.connect(self._scan_finished)
        self._scanner.profile_message.connect(self._profile_message)

        layout = QVBoxLayout()

        label = QLabel("Select COM Port")
        label.setStyleSheet("font-weight:bold;")

        self.port_combo = QComboBox()
        self.port_combo.setToolTip(
            "Serial ports currently connected to this system"
        )

        self.refresh_btn = QPushButton("REFRESH PORTS")
        self.refresh_btn.setToolTip("Re-scan for connected COM ports")

        self.status_lbl = QLabel("No COM ports detected")
        self.status_lbl.setWordWrap(True)
        self.status_lbl.setStyleSheet("color:#555;")
        self.selected_lbl = QLabel("Selected device: none")
        self.selected_lbl.setWordWrap(True)

        layout.addWidget(label)
        layout.addWidget(self.port_combo)
        layout.addWidget(self.refresh_btn)
        layout.addWidget(self.status_lbl)
        layout.addWidget(self.selected_lbl)

        self.setLayout(layout)

        self.refresh_btn.clicked.connect(self.refresh_ports)
        self.port_combo.currentIndexChanged.connect(
            self.on_port_selected
        )

        self.timer = QTimer(self)
        self.timer.setInterval(self.POLL_INTERVAL_MS)
        self.timer.timeout.connect(self.poll_ports)

    def start_monitoring(self):
        """Begin automatic detection of newly connected COM ports."""

        if self.timer.isActive():
            return

        self._accept_results = True
        self.refresh_ports(announce_all=True)
        self.timer.start()

    def stop_monitoring(self):
        self.timer.stop()
        self._accept_results = False

    def poll_ports(self):
        """Timer tick: refresh quietly, announcing only new arrivals."""
        self.refresh_ports(announce_all=False)

    def refresh_ports(self, announce_all=False):

        if self._scan_in_progress or not self._accept_results:
            return

        self._scan_in_progress = True
        self._announce_all = announce_all
        self.refresh_btn.setEnabled(False)
        self.status_lbl.setText("Scanning COM ports...")
        # A daemon scan cannot hold up window closure if a Windows driver hangs.
        threading.Thread(
            target=self._scanner.run,
            name="COM-port-scan",
            daemon=True,
        ).start()

    @Slot(object, str)
    def _scan_finished(self, result, error):
        self._scan_in_progress = False
        if not self._accept_results:
            return
        self.refresh_btn.setEnabled(True)
        if error:
            self.status_lbl.setText("COM port scan failed; retry available")
            self.log_requested.emit(f"[FAIL] COM port scan error: {error}")
            return
        self._apply_scan(result, self._announce_all)

    @Slot(str)
    def _profile_message(self, message):
        if self._accept_results:
            self.log_requested.emit(message)

    def _apply_scan(self, result, announce_all):
        try:
            previous = {d.get("port") for d in self.devices}
            selected = self.port_combo.currentText()
            previous_device = self.current_device()

            ports, new_ports = result

            removed = sorted(
                p for p in previous
                if p and p not in {d["port"] for d in ports}
            )

            for port in removed:
                self.log_requested.emit(
                    f"[WARN] COM Port Disconnected : {port}"
                )

            changed = (
                [d.get("port") for d in ports]
                != [d.get("port") for d in self.devices]
            )

            self.devices = ports

            if changed:
                self.port_combo.blockSignals(True)
                self.port_combo.clear()
                self.port_combo.addItems(
                    [d["port"] for d in ports]
                )
                self.port_combo.blockSignals(False)

            if ports:
                self.status_lbl.setText(
                    f"{len(ports)} COM port(s) detected"
                )
            else:
                self.status_lbl.setText("No COM ports detected")
                self.selected_lbl.setText("Selected device: none")
                self.device_selected.emit({})

            for dev in new_ports:
                self.log_requested.emit(
                    f"[INFO] New COM Port Detected : {dev['port']}"
                )
                self.describe_device(dev)

            if not ports:
                return

            # Keep the user's choice while it remains connected.
            target = selected if selected in [d["port"] for d in ports] else ports[0]["port"]

            index = self.port_combo.findText(target)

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

        self.selected_lbl.setText(
            f"Selected: {device.get('port', 'N/A')} - {device.get('name', 'Unknown')}\n"
            f"VID: {device.get('vid', 'N/A')}  PID: {device.get('pid', 'N/A')}  "
            f"Serial: {device.get('serial', 'N/A')}"
        )
        self.device_selected.emit(device)
        self.log_requested.emit(f"[INFO] Selected COM port: {device.get('port', 'N/A')}")
        self.describe_device(device)

    def describe_device(self, device):
        """Print the full device record for a COM port to the event log."""

        emit = self.log_requested.emit

        emit("--------------------------------")
        emit(f"[INFO] COM Port Device : {device.get('port', 'N/A')}")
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
