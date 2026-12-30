from PySide6.QtWidgets import (
    QGroupBox,
    QVBoxLayout,
    QLabel,
    QComboBox,
    QProgressBar
    ,QCheckBox,
    QMessageBox,
    QPushButton,
)
from PySide6.QtCore import Signal, Qt
from core.test_runner import TestRunner
from plugins.serial_console import SerialConsole
from plugins.security_descriptor_evidence import (
    DFUEntryEvidence,
    DriverExploitationEvidence,
    FirmwareUpdateEvidence,
    DeviceImpersonationEvidence,
    FirmwareDowngradeEvidence,
)
from plugins.usb_protocol_fuzzing import USBProtocolFuzzing
from plugins.malformed_descriptor_injection import MalformedDescriptorInjection
from plugins.security_cases import (
    UnauthorizedDeviceAccess,
    UnauthorizedConfigurationChanges,
    AuthenticationBypass,
    ConfigurationExtraction,
    CryptographicKeyExtraction,
    SecurityControlBypass,
)
from core.test_suite import SUITE_NAME, STANDARD, STRESS
from ui.suite_results_panel import SuiteResultsPanel
from ui.dashboard_panel import DashboardPanel


VALIDATION_CATEGORY = "Verification & Validation"
SECURITY_CATEGORY = "Security Testing"
SECURITY_CASES = (
    DriverExploitationEvidence.name,
    FirmwareUpdateEvidence.name,
    DeviceImpersonationEvidence.name,
    MalformedDescriptorInjection.name,
    USBProtocolFuzzing.name,
    UnauthorizedDeviceAccess.name,
    UnauthorizedConfigurationChanges.name,
    AuthenticationBypass.name,
    ConfigurationExtraction.name,
    CryptographicKeyExtraction.name,
    SecurityControlBypass.name,
    FirmwareDowngradeEvidence.name,
    DFUEntryEvidence.name,
)
# Read-only descriptor-evidence cases: runnable, but the security assessment
# stays blocked because the attack itself is not verified.
SECURITY_EVIDENCE_CASES = {
    DFUEntryEvidence.name,
    DriverExploitationEvidence.name,
    FirmwareUpdateEvidence.name,
    DeviceImpersonationEvidence.name,
    FirmwareDowngradeEvidence.name,
}
# Active USB control-request probes: require an explicit hardware confirmation.
ACTIVE_USB_CASES = {
    USBProtocolFuzzing.name,
    MalformedDescriptorInjection.name,
}
# Active serial command-channel cases: run like the named security reviews and
# require a COM port.
COMMAND_CHANNEL_CASES = {
    UnauthorizedDeviceAccess.name,
    UnauthorizedConfigurationChanges.name,
    AuthenticationBypass.name,
    ConfigurationExtraction.name,
    CryptographicKeyExtraction.name,
    SecurityControlBypass.name,
}


class TestPanel(QGroupBox):

    log_requested = Signal(str)
    progress_requested = Signal(int)
    suite_row_changed = Signal(dict)
    suite_completed = Signal(dict)
    run_completed = Signal(str)
    phase_changed = Signal(str)
    phase_updated = Signal(str)
    activity_changed = Signal()
    suite_results_requested = Signal()

    def __init__(self):
        
        super().__init__("Test Execution")

        self.runner = TestRunner()

        self.selected_device = {}
        self.serial_console = None
        self.suite_panel = None
        self.suite_active = False
        self.dashboard: DashboardPanel | None = None
        self.suite_row_changed.connect(self.update_suite_row)
        self.suite_completed.connect(self.finish_suite)
        self.run_completed.connect(self.finish_run)
        self.phase_changed.connect(self.set_phase)


        layout = QVBoxLayout()
        layout.setSpacing(6)

        category_title = QLabel("2. Select testing category (V&V recommended first)")
        category_title.setWordWrap(True)
        category_title.setStyleSheet("font-weight: bold;")
        self.category = QComboBox()
        self.category.addItems([VALIDATION_CATEGORY, SECURITY_CATEGORY])

        title = QLabel("3. Select test case")
        title.setStyleSheet("font-weight: bold;")

        self.profile = QComboBox()
        self.profile.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
        self.profile.setMinimumContentsLength(12)

        self.selection_description = QLabel()
        self.selection_description.setWordWrap(True)

        # Placed beside the run status by the main window so it is always visible.
        self.progress = QProgressBar()
        self.progress.setRange(0, 100)
        self.progress.setValue(0)
        self.progress.setTextVisible(True)
        self.progress_requested.connect(self.progress.setValue)

        self.hardware_checkbox = QCheckBox("Hardware mode")
        self.hardware_checkbox.setToolTip("Enable real device interactions (pyusb/pyserial required)")
        self.mode_description = QLabel()
        self.mode_description.setWordWrap(True)
        self.generic_probe_checkbox = QCheckBox("Generic Modbus probe")
        self.generic_probe_checkbox.setToolTip(
            "Send read-only Modbus RTU requests (Read Registers / Report Slave ID). "
            "CDC Validation uses them when the port is silent; serial security reviews use "
            "them when the device has no profile commands. Needs Hardware mode. "
            "Off by default; never sends a write."
        )
        self.hardware_checkbox.toggled.connect(self.update_mode_description)
        self.update_mode_description(False)
        self.suite_description = QLabel(
            "<ul style='margin: 0px; padding-left: 18px;'>" +
            "".join(f"<li>{name}</li>" for name in STANDARD) + "</ul>"
        )
        self.suite_description.setTextFormat(Qt.TextFormat.RichText)
        self.suite_description.setWordWrap(True)
        self.suite_description.setToolTip(
            "Live results and combined PDF/CSV reports. Absent interfaces are skipped; "
            "unavailable evidence is blocked. Each check runs once, followed by automatic "
            "completion after 10 seconds. "
            "Serial, stress and packet analysis workflows are separate."
        )
        self.category.currentTextChanged.connect(self.update_category)
        self.profile.currentIndexChanged.connect(self.update_selection)

        layout.addWidget(category_title)
        layout.addWidget(self.category)
        layout.addWidget(title)
        layout.addWidget(self.profile)
        layout.addWidget(self.selection_description)
        layout.addWidget(self.hardware_checkbox)
        layout.addWidget(self.mode_description)
        layout.addWidget(self.generic_probe_checkbox)
        layout.addWidget(self.suite_description)
        self.view_results_btn = QPushButton("View Results")
        self.view_results_btn.setEnabled(False)
        self.view_results_btn.clicked.connect(self.show_suite_results)
        layout.addWidget(self.view_results_btn)
        layout.addStretch()

        self.setLayout(layout)
        self.update_category()

    def update_category(self):
        self.profile.blockSignals(True)
        self.profile.clear()
        if self.category.currentText() == VALIDATION_CATEGORY:
            self.profile.addItem(SUITE_NAME, "available")
            for name in ("Enumeration Stress Test", "Reconnect Validation",
                         "Stability Validation", "Serial Console"):
                self.profile.addItem(name, "available")
        else:
            for name in ("CDC Security Review", "HID Attack Surface Review",
                         "Storage Exposure Review"):
                self.profile.addItem(name, "available")
            for name in SECURITY_CASES:
                if name in ACTIVE_USB_CASES:
                    availability = "active-fuzzing"
                elif name in SECURITY_EVIDENCE_CASES:
                    availability = "evidence-only"
                elif name in COMMAND_CHANNEL_CASES:
                    availability = "available"
                else:
                    availability = "not-implemented"
                self.profile.addItem(name, availability)
        self.profile.blockSignals(False)
        self.update_selection()

    def selection_is_runnable(self):
        availability = self.profile.currentData()
        if self.selected_device.get("discovery") == "usb" and availability not in ("evidence-only", "active-fuzzing"):
            return False
        return availability in ("available", "evidence-only", "active-fuzzing")

    def update_selection(self):
        availability = self.profile.currentData()
        if availability == "not-implemented":
            description = f"{self.profile.currentText()}\nNot implemented yet. This security case cannot be run."
        elif availability == "evidence-only":
            description = (
                f"{self.profile.currentText()}\nRead-only evidence collection only. "
                "Hardware mode and a verifiable USB serial number are required; "
                "the security assessment remains blocked because the attack is not verified."
            )
        elif availability == "active-fuzzing":
            if self.profile.currentText() == MalformedDescriptorInjection.name:
                description = (
                    f"{self.profile.currentText()}\n"
                    "Active hardware test: a bounded set of malformed standard USB descriptor requests. "
                    "Requires a verifiable USB serial number and a compatible USB driver; "
                    "responses are evidence, not a security pass."
                )
            else:
                description = (
                    f"{self.profile.currentText()}\n"
                    "Active hardware test: up to 100 malformed standard USB descriptor requests. "
                    "Requires a verifiable USB serial number and a compatible USB driver; "
                    "responses are evidence, not a security pass."
                )
        elif self.selected_device.get("discovery") == "usb" and availability == "available":
            description = "This workflow requires a COM port. Select a COM device to run it."
        elif self.category.currentText() == SECURITY_CATEGORY:
            description = "Existing security review; enable Hardware mode for supported live checks."
        elif self.profile.currentText() == "Serial Console":
            description = "Manual communication tool, not an automated test."
        else:
            description = "Select Hardware mode for supported live device checks."
        self.profile.setToolTip(self.profile.currentText())
        self.selection_description.setText(description)
        self.suite_description.setVisible(self.profile.currentText() == SUITE_NAME)
        self.activity_changed.emit()

    def start_blocked_reason(self):
        """Explain why START TEST is unavailable; empty when a test can start."""
        if self.runner.running or self.suite_active:
            return "A test is running or finishing. Wait for it to end."
        if not self.selected_device:
            return "Scan and select a device first."
        if not self.selection_is_runnable():
            if self.selected_device.get("discovery") == "usb":
                return "This test needs a COM port. Change the device list to COM ports and scan."
            return "The selected test case cannot be run."
        return ""

    def can_stop(self):
        """True while a run, its reports or a serial console connection is active."""
        return bool(
            self.runner.running or self.suite_active
            or (self.serial_console is not None and self.serial_console.is_connected)
        )

    def start_test(self):

        self.log_message("[INFO] START BUTTON PRESSED")
        if self.suite_active:
            self.log_message("[WARN] Wait for the current suite and its reports to finish.")
            return
        if not self.selection_is_runnable():
            self.log_message(f"[WARN] {self.selection_description.text()}")
            return
        if not self.selected_device:
            self.log_message(
                "[FAIL] Please select a device first"
            )
            return

        # Log selected device info
        self.log_message(f"[INFO] Device Selected: {self.selected_device.get('name','Unknown')}")
        self.log_message(f"[INFO] VID : {self.selected_device.get('vid','N/A')}")
        self.log_message(f"[INFO] PID : {self.selected_device.get('pid','N/A')}")
        profile = self.profile.currentText()
        if self.runner.running:
            self.log_message("[WARN] Stop the running test before opening the console or starting another test.")
            return

        if profile == "Serial Console":
            if self.serial_console is None:
                self.serial_console = SerialConsole(self)
                self.serial_console.connection_changed.connect(self.activity_changed)
            self.serial_console.select_port(self.selected_device.get("port", ""))
            self.serial_console.show()
            self.serial_console.raise_()
            self.serial_console.activateWindow()
            self.log_message("[INFO] Manual serial console opened. Select settings and click Connect; hardware mode is not required.")
            return

        if self.serial_console is not None and self.serial_console.is_connected:
            self.log_message("[WARN] Disconnect the serial console before starting automated tests.")
            return

        if self.serial_console is not None:
            self.serial_console.close()

        suite = profile == SUITE_NAME
        if profile in ACTIVE_USB_CASES and self.hardware_checkbox.isChecked():
            if profile == MalformedDescriptorInjection.name:
                title = "Run malformed USB descriptor injection?"
                message = (
                    "A bounded set of malformed USB descriptor requests will be sent to the selected device. "
                    "This may disrupt or disconnect it. Use only an authorized lab device. Continue?"
                )
            else:
                title = "Run USB protocol fuzzing?"
                message = (
                    "Up to 100 malformed USB control requests will be sent to the selected device. "
                    "This may disrupt or disconnect it. Use only an authorized lab device. Continue?"
                )
            answer = QMessageBox.question(
                self, title, message,
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            )
            if answer != QMessageBox.StandardButton.Yes:
                return
        if profile in STRESS:
            answer = QMessageBox.question(
                self, "Run stress profile?",
                ("This test requires 51 manual disconnect/reconnect cycles on the selected COM port. "
                 "It does not test device load. Watch the phase and event log for each action. Continue?"
                 if profile == "Stability Validation" else
                 "Repeated live descriptor reads may load the device. Run only in an "
                 "authorized maintenance window. Continue?"),
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            )
            if answer != QMessageBox.StandardButton.Yes:
                return
        if profile == "Reconnect Validation":
            answer = QMessageBox.question(
                self, "Run reconnect validation?",
                "This test requires 51 manual disconnect/reconnect cycles on the selected COM port. "
                "Watch the phase and event log for each action. Continue?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            )
            if answer != QMessageBox.StandardButton.Yes:
                return
        if suite and self.hardware_checkbox.isChecked():
            answer = QMessageBox.question(
                self, "Passive CDC reception",
                "CDC validation will open the selected serial port and listen for unsolicited data "
                "without sending a request. Opening a port may change its control lines. Continue?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            )
            if answer != QMessageBox.StandardButton.Yes:
                return
        if suite:
            if self.suite_panel is None:
                self.suite_panel = SuiteResultsPanel(self)
            self.suite_panel.reset(self.hardware_checkbox.isChecked())
            self.view_results_btn.setEnabled(True)
            self.show_suite_results()
            self.suite_active = True
            self.update_serial_lock()
            self.category.setEnabled(False)
            self.profile.setEnabled(False)
            self.hardware_checkbox.setEnabled(False)
            self.generic_probe_checkbox.setEnabled(False)

        if self.dashboard is not None:
             self.dashboard.increment_test_runs()

        self.progress.setValue(0)
        self.set_phase(
            f"Running {profile} on {self.selected_device.get('port', 'N/A')} "
            f"({'hardware' if self.hardware_checkbox.isChecked() else 'metadata only'})."
        )
        suite_options = {}
        if suite:
            suite_options = {
                "suite_update": self.suite_row_changed.emit,
                "suite_finished": self.suite_completed.emit,
            }
        self.runner.start(
            profile,
            dict(self.selected_device,
                 generic_probe_opt_in=self.generic_probe_checkbox.isChecked()),
            self.log_message,
            self.update_progress,
            use_hardware=self.hardware_checkbox.isChecked(),
            finished_callback=self.run_completed.emit,
            phase_callback=self.phase_changed.emit,
            **suite_options,
        )
        self.activity_changed.emit()

    def update_suite_row(self, row):
        if self.suite_panel is not None:
            self.suite_panel.update_result(row)

    def show_suite_results(self):
        if self.suite_panel is not None:
            if self.suite_panel.embedded:
                self.suite_results_requested.emit()
                self.suite_panel.table.setFocus()
                return
            if self.suite_panel.isMinimized():
                self.suite_panel.showNormal()
            else:
                self.suite_panel.show()
            self.suite_panel.raise_()
            self.suite_panel.activateWindow()

    def finish_suite(self, result):
        if self.suite_panel is not None:
            self.suite_panel.finish(result)
        self.category.setEnabled(True)
        self.profile.setEnabled(True)
        self.hardware_checkbox.setEnabled(True)
        self.generic_probe_checkbox.setEnabled(True)
        self.suite_active = False
        self.update_serial_lock()
        self.activity_changed.emit()

    def finish_run(self, status):
        self.set_phase(f"Finished: {status}")
        if self.dashboard is not None:
            self.dashboard.record_run(status)
        self.activity_changed.emit()

    def set_phase(self, text):
        self.phase_updated.emit(text)

    def update_mode_description(self, hardware):
        self.mode_description.setText(
            "Live USB/serial access is enabled for supported checks."
            if hardware else
            "Metadata only: no live USB/serial I/O; hardware-dependent checks may be blocked."
        )

    def stop_test(self):

        self.log_message("[INFO] STOP BUTTON PRESSED")
        self.runner.stop()
        if self.runner.running:
            self.set_phase("Stop requested; waiting for the current operation and reports.")
            self.log_message(
                "[INFO] Safe stop requested. Waiting for current test operation and report save; "
                "new tests remain blocked."
            )
        if self.serial_console is not None:
            self.serial_console.disconnect_port()

    def update_serial_lock(self):
        if self.serial_console is not None:
            self.serial_console.connection_blocked_reason = (
                "Device suite is active; wait for operations and reports to finish."
                if self.suite_active else None
            )
            self.serial_console.setEnabled(not self.suite_active)


    def update_progress(self, value):

        self.progress_requested.emit(value)


    def log_message(self, message):

        print(message)
        self.log_requested.emit(message)

    def set_selected_device(self, device):

        self.selected_device = device
        self.update_selection()