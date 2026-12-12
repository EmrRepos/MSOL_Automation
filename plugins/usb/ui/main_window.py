import sys
from pathlib import Path

if not getattr(sys, "frozen", False):
    sys.path.append(str(Path(__file__).resolve().parents[3]))

from framework.release_info import about_text
from PySide6.QtWidgets import (
    QMainWindow,
    QWidget,
    QVBoxLayout,
    QSplitter,
    QScrollArea,
    QFrame,
    QSizePolicy,
    QMessageBox,
    QLabel,
    QTabWidget,
)
from PySide6.QtCore import Qt
from ui.header import Header
from ui.top_toolbar import TopToolbar
from ui.dashboard_panel import DashboardPanel
from ui.com_port_panel import COMPortPanel
from ui.test_panel import TestPanel
from ui.suite_results_panel import SuiteResultsPanel
from ui.log_panel import LogPanel
from ui.settings_dialog import SettingsDialog
from ui.report_center import ReportCenter
from ui.packet_analysis_dialog import PacketAnalysisDialog


class MainWindow(QMainWindow):

    SIDEBAR_WIDTH = 400

    def __init__(self):

        super().__init__()

        self.setWindowTitle(
            "USB Validation & Security Testing Console"
        )
        help_menu = self.menuBar().addMenu("Help")
        help_menu.addAction("About", self.show_about)

        self.resize(1400, 900)

        central = QWidget()
        self.setCentralWidget(central)

        layout = QVBoxLayout()

        self.header = Header()
        self.toolbar = TopToolbar()
        self.dashboard = DashboardPanel()
        self.com_port_panel = COMPortPanel()
        self.test_panel = TestPanel()
        self.log_panel = LogPanel()
        self.results_panel = SuiteResultsPanel(self, embedded=True)
        self.test_panel.suite_panel = self.results_panel
        self.report_center = ReportCenter()
        self.analysis_dialog = None

        self.test_panel.dashboard = self.dashboard
        self.test_panel.log_requested.connect(self.log_panel.log)
        self.test_panel.activity_changed.connect(self.update_actions)
        self.test_panel.suite_results_requested.connect(self.show_suite_results)
        self.run_status = QLabel("Ready - select a device and test profile.")
        self.run_status.setWordWrap(True)
        self.test_panel.phase_updated.connect(self.run_status.setText)

        # Left sidebar: COM port selection and test execution.
        sidebar = QWidget()
        sidebar_layout = QVBoxLayout()
        sidebar_layout.setContentsMargins(0, 0, 0, 0)
        sidebar_layout.setSpacing(10)
        sidebar_layout.addWidget(self.com_port_panel)
        sidebar_layout.addWidget(self.test_panel)
        sidebar_layout.addStretch()
        sidebar.setLayout(sidebar_layout)
        self.sidebar_scroll = QScrollArea()
        self.sidebar_scroll.setWidgetResizable(True)
        self.sidebar_scroll.setFrameShape(QFrame.Shape.NoFrame)
        self.sidebar_scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.sidebar_scroll.setMinimumWidth(self.SIDEBAR_WIDTH)
        self.sidebar_scroll.setMaximumWidth(self.SIDEBAR_WIDTH + 80)
        self.sidebar_scroll.setWidget(sidebar)

        splitter = QSplitter(Qt.Horizontal)
        splitter.addWidget(self.sidebar_scroll)
        self.output_tabs = QTabWidget()
        self.output_tabs.addTab(self.log_panel, "Live Event Log")
        self.output_tabs.addTab(self.results_panel, "Standard USB Validation")
        splitter.addWidget(self.output_tabs)
        splitter.setStretchFactor(0, 0)
        splitter.setStretchFactor(1, 1)
        splitter.setSizes([self.SIDEBAR_WIDTH, 1080])

        layout.addWidget(self.header)
        layout.addWidget(self.dashboard)
        layout.addWidget(self.toolbar)
        layout.addWidget(self.run_status)
        layout.addWidget(splitter, 1)

        self.header.setSizePolicy(
            QSizePolicy.Preferred, QSizePolicy.Fixed
        )
        self.dashboard.setSizePolicy(
            QSizePolicy.Preferred, QSizePolicy.Fixed
        )

        central.setLayout(layout)

        self.toolbar.settings_btn.clicked.connect(
            self.open_settings
        )

        self.toolbar.start_btn.clicked.connect(self.test_panel.start_test)
        self.toolbar.stop_btn.clicked.connect(self.test_panel.stop_test)
        self.toolbar.report_btn.clicked.connect(self.export_report)
        self.toolbar.report_btn.clicked.connect(self.show_reports)
        self.toolbar.analysis_btn.clicked.connect(self.open_packet_analysis)

        self.com_port_panel.log_requested.connect(self.log_panel.log)
        self.com_port_panel.device_selected.connect(
            self.test_panel.set_selected_device
        )
        self.com_port_panel.device_selected.connect(
            self.on_device_selected
        )

        self.update_actions()

    def show_about(self):
        QMessageBox.about(
            self, "About USB",
            about_text("USB Validation & Security Testing Console"),
        )

    def on_device_selected(self, device):
        self.dashboard.set_total_devices(len(self.com_port_panel.devices))
        self.update_actions()

    def update_actions(self):
        self.toolbar.start_btn.setEnabled(
            bool(self.test_panel.selected_device)
            and not self.test_panel.runner.running
            and not self.test_panel.suite_active
            and self.test_panel.selection_is_runnable()
        )

    def show_suite_results(self):
        self.output_tabs.setCurrentWidget(self.results_panel)

    def open_settings(self):

        dialog = SettingsDialog()

        dialog.exec()

    def export_report(self):

        self.log_panel.log(
            "[INFO] Reports are generated automatically after each test"
        )

    def show_reports(self):

        self.report_center.load_reports()
        self.report_center.show()

    def open_packet_analysis(self):
        if self.analysis_dialog is None:
            self.analysis_dialog = PacketAnalysisDialog(self)
            self.analysis_dialog.log_requested.connect(self.log_panel.log)

        self.analysis_dialog.show()
        self.analysis_dialog.raise_()
        self.analysis_dialog.activateWindow()

    def closeEvent(self, event):

        if self.test_panel.runner.running:
            self.test_panel.runner.stop()
            QMessageBox.information(
                self, "Test still running",
                "Stop requested. Wait for the current operation and suite reports "
                "to finish, then close the application.",
            )
            event.ignore()
            return
        if self.analysis_dialog is not None and not self.analysis_dialog.close():
            event.ignore()
            return
        if self.test_panel.serial_console is not None:
            self.test_panel.serial_console.close()
        self.com_port_panel.stop_scanning()

        super().closeEvent(event)
