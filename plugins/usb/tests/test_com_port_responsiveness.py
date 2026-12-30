import os
import threading
import time
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtCore import QPoint, QTimer
from PySide6.QtGui import QPalette
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication, QPushButton, QStyle, QStyleOptionComboBox

from core.com_port_manager import COMPortManager
from core.usb_device_manager import USBDeviceManager, refresh_usb_device, verify_unique_usb_serial
from core.theme import LIGHT_THEME, LOG_COLORS, STATUS_COLORS
from ui.com_port_panel import COMPortPanel, _PortScanner
from ui.main_window import MainWindow


def port_info(port="COM6", hwid="USB VID:PID=15A2:0400"):
    return SimpleNamespace(
        device=port, hwid=hwid, description=f"USB Port ({port})",
        vid=0x15A2, pid=0x0400, serial_number="123", manufacturer="Vendor",
    )


class MetadataCacheTests(unittest.TestCase):
    def test_manager_creation_does_not_connect_to_wmi(self):
        with patch("core.com_port_manager.DeviceManager") as factory:
            COMPortManager()
            factory.assert_not_called()

    def test_unchanged_ports_reuse_metadata_and_changes_invalidate(self):
        manager = COMPortManager()
        with (
            patch("core.com_port_manager.list_ports.comports") as discover,
            patch.object(manager, "_usb_devices_by_port", return_value={}) as wmi,
        ):
            discover.return_value = [port_info()]
            first, new = manager.scan()
            self.assertEqual(new, [])
            self.assertEqual(first[0]["port"], "COM6")
            manager.scan()
            self.assertEqual(wmi.call_count, 1)

            discover.return_value = [port_info("COM7")]
            _, new = manager.scan()
            self.assertEqual(new[0]["port"], "COM7")
            self.assertEqual(wmi.call_count, 2)

            discover.return_value = []
            self.assertEqual(manager.scan(), ([], []))
            discover.return_value = [port_info("COM7")]
            manager.scan()
            self.assertEqual(wmi.call_count, 3)

    def test_discovery_error_is_not_treated_as_disconnection(self):
        manager = COMPortManager()
        with (
            patch("core.com_port_manager.list_ports.comports", return_value=[port_info()]),
            patch.object(manager, "_usb_devices_by_port", return_value={}),
        ):
            manager.scan()
        with patch(
            "core.com_port_manager.list_ports.comports",
            side_effect=OSError("Discovery unavailable"),
        ):
            with self.assertRaisesRegex(OSError, "Discovery unavailable"):
                manager.scan()
        self.assertEqual(manager._known_ports, {"COM6"})

    def test_scanner_creates_profiles_on_initial_scan_and_reports_failures(self):
        devices = [
            {"port": "COM6", "usb_backed": True, "vid": "1234", "pid": "5678"},
            {"port": "COM7", "usb_backed": True, "vid": "N/A", "pid": "5678"},
        ]
        manager = SimpleNamespace(scan=lambda: (devices, []))
        scanner = _PortScanner(manager)
        messages, completed = [], []
        scanner.profile_message.connect(messages.append)
        scanner.completed.connect(lambda result, error, kind, generation: completed.append((result, error)))
        with patch("ui.com_port_panel.create_discovered_profile", side_effect=[
            "created.json", ValueError("VID unavailable"), None, ValueError("VID unavailable")
        ]):
            scanner.run()
            scanner.run()
        self.assertEqual(completed, [((devices, []), ""), ((devices, []), "")])
        self.assertTrue(any("created.json" in message for message in messages))
        self.assertEqual(sum("VID unavailable" in message for message in messages), 1)

    def test_scanner_creates_profiles_for_existing_and_new_devices(self):
        devices = [{"port": "COM6", "usb_backed": True, "vid": "1234", "pid": "5678"}]
        scanner = _PortScanner(SimpleNamespace(scan=lambda: (list(devices), [])))
        messages = []
        scanner.profile_message.connect(messages.append)
        with tempfile.TemporaryDirectory() as folder, \
             patch("core.device_profile.PROFILE_DIR", folder), \
             patch("core.device_profile.sys.frozen", False, create=True):
            scanner.run()
            devices.append({"port": "COM7", "usb_backed": True, "vid": "ABCD", "pid": "0001"})
            scanner.run()
            scanner.run()
            self.assertEqual(
                sorted(path.name for path in Path(folder).glob("*.json")),
                ["auto_1234_5678.json", "auto_ABCD_0001.json"],
            )
        self.assertEqual(sum("Created command-free USB profile" in message for message in messages), 2)


class USBDiscoveryTests(unittest.TestCase):
    def test_present_physical_usb_nodes_are_listed_without_com_or_profiles(self):
        def node(device_id, name):
            return (device_id, name, "Vendor", "HIDClass")
        connection = SimpleNamespace(fetch_as_lists=lambda *args, **kwargs: [
            node("USB\\VID_1234&PID_5678\\SERIAL1", "Fixture"),
            node("USB\\VID_1234&PID_5678&MI_00\\SERIAL1", "Interface"),
            node("HID\\VID_1234&PID_5678\\SERIAL1", "HID child"),
        ])
        with patch.dict("sys.modules", {"wmi": SimpleNamespace(WMI=lambda: connection)}):
            devices = USBDeviceManager._enumerate()
        self.assertEqual(len(devices), 1)
        device = devices[0]
        self.assertEqual((device["vid"], device["pid"], device["serial"]), ("1234", "5678", "SERIAL1"))
        self.assertEqual(device["port"], "N/A")
        self.assertEqual(device["discovery"], "usb")
        scanner = _PortScanner(SimpleNamespace(scan=lambda: (devices, [])))
        with patch("ui.com_port_panel.create_discovered_profile") as create:
            scanner.run()
        create.assert_not_called()

    def test_usb_identity_presence_and_duplicate_serial_are_checked(self):
        device = {
            "device_id": "USB\\VID_1234&PID_5678\\SERIAL1", "vid": "1234",
            "pid": "5678", "serial": "SERIAL1",
        }
        with patch.object(USBDeviceManager, "list_devices", return_value=[device]):
            self.assertEqual(refresh_usb_device(device), device)
            verify_unique_usb_serial(device)
        with patch.object(USBDeviceManager, "list_devices", return_value=[]):
            with self.assertRaises(ConnectionError):
                refresh_usb_device(device)
        with patch.object(USBDeviceManager, "list_devices", return_value=[device, dict(device, device_id="other")]):
            with self.assertRaisesRegex(ConnectionError, "ambiguous"):
                verify_unique_usb_serial(device)


class PanelResponsivenessTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        self.release = threading.Event()
        self.started = threading.Event()
        self.calls = 0
        self.scan_thread = None
        self.error = None
        self.records = [{"port": "COM6", "name": "Serial Device"}]
        test = self

        class SlowManager:
            def scan(self):
                test.calls += 1
                test.scan_thread = threading.get_ident()
                test.started.set()
                if not test.release.wait(3):
                    raise TimeoutError("Test did not release scan")
                if test.error:
                    raise test.error
                return test.records, []

        with patch("ui.com_port_panel.COMPortManager", SlowManager):
            self.panel = COMPortPanel()
        self.logs = []
        self.panel.log_requested.connect(self.logs.append)

    def wait_until(self, predicate, timeout=2):
        deadline = time.monotonic() + timeout
        while not predicate() and time.monotonic() < deadline:
            QTest.qWait(10)
        self.assertTrue(predicate(), "Timed out waiting for scan")

    def tearDown(self):
        self.release.set()
        self.wait_until(lambda: not self.panel._scan_in_progress)
        self.panel.stop_scanning()
        self.panel.deleteLater()
        self.app.processEvents()

    def test_selecting_device_kind_does_not_start_a_scan(self):
        with patch.object(self.panel.usb_manager, "scan") as scan:
            self.panel.device_kind.setCurrentText("USB devices")
            QTest.qWait(50)
            self.assertTrue(self.panel.device_kind.isEnabled())
            self.assertFalse(self.panel._scan_in_progress)
            scan.assert_not_called()
            self.panel.device_kind.setCurrentText("COM ports")
            self.assertEqual(self.calls, 0)

    def test_manual_scan_is_not_repeated_automatically(self):
        self.release.set()
        self.panel.refresh_btn.click()
        self.wait_until(lambda: not self.panel._scan_in_progress)
        self.assertEqual(self.calls, 1)
        QTest.qWait(2100)
        self.assertEqual(self.calls, 1)

    def test_switch_during_scan_allows_other_scan_and_discards_old_result(self):
        usb_started = threading.Event()
        usb_release = threading.Event()
        usb = {"port": "N/A", "name": "USB", "vid": "1234", "pid": "5678",
               "device_id": "USB\\fixture", "selection_key": "USB\\fixture", "discovery": "usb"}
        def usb_scan():
            usb_started.set()
            if not usb_release.wait(3):
                raise TimeoutError("Test did not release USB scan")
            return [usb], []

        try:
            with patch.object(self.panel.usb_manager, "scan", side_effect=usb_scan):
                self.panel.device_kind.setCurrentText("USB devices")
                self.panel.refresh_ports()
                self.wait_until(usb_started.is_set)
                self.assertTrue(self.panel.device_kind.isEnabled())
                self.panel.device_kind.setCurrentText("COM ports")
                self.assertTrue(self.panel.refresh_btn.isEnabled())
                self.panel.refresh_ports()
                self.wait_until(self.started.is_set)
                self.release.set()
                self.wait_until(lambda: self.panel.current_device().get("port") == "COM6")
                usb_release.set()
                self.wait_until(lambda: not self.panel._scan_in_progress)
                self.assertEqual(self.panel.current_device()["port"], "COM6")
        finally:
            usb_release.set()

    def test_slow_scan_keeps_heartbeat_and_clicks_responsive(self):
        ticks = []
        timer = QTimer()
        timer.setInterval(10)
        timer.timeout.connect(lambda: ticks.append(time.monotonic()))
        timer.start()
        button = QPushButton()
        clicks = []
        button.clicked.connect(lambda: clicks.append(True))
        selected_threads = []
        self.panel.device_selected.connect(
            lambda _: selected_threads.append(threading.get_ident())
        )
        try:
            start = time.monotonic()
            self.panel.refresh_btn.click()
            self.assertLess(time.monotonic() - start, 0.15)
            self.wait_until(self.started.is_set)
            QTest.qWait(250)
            button.click()
            self.assertEqual(clicks, [True])
            self.assertGreaterEqual(len(ticks), 5)
            self.assertTrue(self.panel._scan_in_progress)
            self.assertNotEqual(self.scan_thread, threading.get_ident())
            self.release.set()
            self.wait_until(lambda: not self.panel._scan_in_progress)
            self.assertEqual(self.panel.port_combo.currentText(), "COM6")
            self.assertEqual(selected_threads, [threading.get_ident()])
        finally:
            timer.stop()

    def test_refresh_requests_do_not_overlap(self):
        self.panel.refresh_ports()
        self.wait_until(self.started.is_set)
        for _ in range(10):
            self.panel.refresh_ports()
        self.assertEqual(self.calls, 1)
        self.assertFalse(self.panel.refresh_btn.isEnabled())
        self.release.set()
        self.wait_until(lambda: not self.panel._scan_in_progress)
        self.assertTrue(self.panel.refresh_btn.isEnabled())

    def test_scan_failure_is_visible_and_retry_succeeds(self):
        self.error = OSError("Driver query failed")
        self.release.set()
        self.panel.refresh_ports()
        self.wait_until(lambda: not self.panel._scan_in_progress)
        self.assertTrue(any("Driver query failed" in log for log in self.logs))
        self.assertTrue(self.panel.refresh_btn.isEnabled())
        self.error = None
        self.panel.refresh_ports()
        self.wait_until(lambda: not self.panel._scan_in_progress)
        self.assertEqual(self.panel.current_device()["port"], "COM6")

    def test_switching_away_and_back_discards_stale_scan(self):
        self.panel.refresh_ports()
        self.wait_until(self.started.is_set)
        self.panel.device_kind.setCurrentText("USB devices")
        self.panel.device_kind.setCurrentText("COM ports")
        self.assertFalse(self.panel.refresh_btn.isEnabled())
        self.release.set()
        self.wait_until(lambda: not self.panel._scan_in_progress)
        self.assertEqual(self.panel.current_device(), {})
        self.assertTrue(self.panel.refresh_btn.isEnabled())
        self.assertIn("click scan", self.panel.status_lbl.text())

    def test_stopping_does_not_wait_for_driver_or_apply_late_results(self):
        self.panel.refresh_ports()
        self.wait_until(self.started.is_set)
        start = time.monotonic()
        self.panel.stop_scanning()
        self.assertLess(time.monotonic() - start, 0.1)
        self.release.set()
        self.wait_until(lambda: not self.panel._scan_in_progress)
        self.assertEqual(self.panel.devices, [])
        self.assertEqual(self.logs, [])

    def test_new_port_does_not_replace_selected_device(self):
        first = {"port": "COM6", "name": "First", "vid": "1111", "pid": "2222", "serial": "A"}
        second = {"port": "COM7", "name": "Second"}
        self.panel._apply_scan(([first], []), True)
        self.panel._apply_scan(([first, second], [second]), False)
        self.assertEqual(self.panel.current_device(), first)
        self.assertIn("COM6", self.panel.selected_lbl.text())
        self.assertIn("1111", self.panel.selected_lbl.text())
        self.assertTrue(any("New COM Port Detected : COM7" in line for line in self.logs))
        updated = dict(first, name="Updated identity")
        self.panel._apply_scan(([updated, second], []), False)
        self.assertIn("Updated identity", self.panel.selected_lbl.text())
        self.assertEqual(self.panel.current_device(), updated)
        self.panel._apply_scan(([second], []), False)
        self.assertEqual(self.panel.current_device(), second)
        self.assertIn("COM7", self.panel.selected_lbl.text())
        self.assertTrue(any("Selected COM port: COM7" in line for line in self.logs))

    def test_usb_selection_is_distinct_from_com_port_and_is_preserved(self):
        first = {
            "name": "Fixture", "vid": "1234", "pid": "5678", "serial": "SERIAL1",
            "port": "N/A", "device_id": "USB\\VID_1234&PID_5678\\SERIAL1",
            "selection_key": "USB\\VID_1234&PID_5678\\SERIAL1", "discovery": "usb",
        }
        second = dict(first, name="Second", device_id="USB\\second", selection_key="USB\\second")
        with patch.object(self.panel, "refresh_ports"):
            self.panel.device_kind.setCurrentText("USB devices")
        self.panel._apply_scan(([first, second], []), True)
        self.panel.port_combo.setCurrentIndex(1)
        self.panel._apply_scan(([first, second], []), False)
        self.assertEqual(self.panel.current_device(), second)
        self.assertIn("Second", self.panel.selected_lbl.text())
        self.assertEqual(self.panel.port_combo.toolTip(), "USB\\second")


class SidebarLayoutTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def test_window_does_not_scan_at_startup(self):
        with patch("core.test_runner.TestHistoryDB"), patch("core.test_runner.ReportGenerator"), \
             patch("core.com_port_manager.COMPortManager.scan", return_value=([], [])) as com_scan, \
             patch("core.usb_device_manager.USBDeviceManager.scan", return_value=([], [])) as usb_scan:
            window = MainWindow()
            try:
                QTest.qWait(50)
                com_scan.assert_not_called()
                usb_scan.assert_not_called()
            finally:
                window.close()

    def test_help_about_displays_release_information(self):
        from framework.release_info import RELEASE_VERSION

        with patch("core.test_runner.TestHistoryDB"), patch("core.test_runner.ReportGenerator"):
            window = MainWindow()
            try:
                help_menu = window.menuBar().actions()[0].menu()
                self.assertEqual(help_menu.title(), "Help")
                with patch("ui.main_window.QMessageBox.about") as dialog:
                    help_menu.actions()[0].trigger()
                text = dialog.call_args.args[2]
                self.assertIn(f"v{RELEASE_VERSION}", text)
                self.assertIn("project author: Kishor Rankhamb", text)
                self.assertIn("EmrRepo", text)
            finally:
                window.close()
                window.deleteLater()
                self.app.processEvents()

    def test_stop_is_enabled_only_while_something_can_be_stopped(self):
        with patch("core.test_runner.TestHistoryDB"), patch("core.test_runner.ReportGenerator"):
            window = MainWindow()
            try:
                stop = window.toolbar.stop_btn
                panel = window.test_panel
                self.assertEqual([action.text() for action in window.menuBar().actions()], ["Help"])
                self.assertFalse(stop.isEnabled())
                panel.runner.running = True
                panel.activity_changed.emit()
                self.assertTrue(stop.isEnabled())
                panel.runner.running = False
                panel.finish_run("PASS")
                self.assertFalse(stop.isEnabled())
                panel.set_selected_device({"port": "COM6", "name": "Fixture"})
                panel.profile.setCurrentText("Serial Console")
                with patch("plugins.serial_console.serial.tools.list_ports.comports", return_value=[]):
                    panel.start_test()
                self.assertFalse(stop.isEnabled())
                connection = Mock(is_open=True, in_waiting=0)
                panel.serial_console.ser = connection
                panel.serial_console.update_controls()
                self.assertTrue(stop.isEnabled())
                stop.click()
                connection.close.assert_called_once_with()
                self.assertFalse(stop.isEnabled())
            finally:
                window.close()
                window.deleteLater()
                self.app.processEvents()

    def test_event_log_colors_levels_and_keeps_text_literal(self):
        with patch("core.test_runner.TestHistoryDB"), patch("core.test_runner.ReportGenerator"):
            window = MainWindow()
            try:
                logs = window.log_panel.logs
                messages = ["[FAIL] <b>raw</b>", "[INFO] plain", "[PASS] ok"]
                for message in messages:
                    window.log_panel.log(message)
                self.assertEqual(logs.toPlainText(), "\n".join(messages))
                block = logs.document().firstBlock()
                shades = []
                while block.isValid():
                    shades.append(block.begin().fragment().charFormat().foreground().color().name().upper())
                    block = block.next()
                self.assertEqual(shades, [LOG_COLORS["FAIL"], "#FFFFFF", LOG_COLORS["PASS"]])
            finally:
                window.close()
                window.deleteLater()
                self.app.processEvents()

    def test_sidebar_keeps_test_controls_accessible_on_short_window(self):
        original_style = self.app.styleSheet()
        self.app.setStyleSheet(LIGHT_THEME)
        with patch("core.test_runner.TestHistoryDB"), patch("core.test_runner.ReportGenerator"):
            window = MainWindow()
            try:
                window.show()
                window.resize(1280, 720)
                self.app.processEvents()
                self.assertEqual(window.height(), 720)
                scroll = window.sidebar_scroll
                self.assertGreater(scroll.verticalScrollBar().maximum(), 0)
                self.assertEqual(scroll.horizontalScrollBar().maximum(), 0)
                progress = window.test_panel.progress
                self.assertFalse(scroll.isAncestorOf(progress))
                self.assertTrue(progress.isVisible())
                bottom = progress.mapTo(window, QPoint(0, progress.height())).y()
                self.assertLessEqual(bottom, scroll.mapTo(window, QPoint(0, 0)).y())
                combo = window.test_panel.profile
                option = QStyleOptionComboBox()
                combo.initStyleOption(option)
                text_width = combo.style().subControlRect(
                    QStyle.ComplexControl.CC_ComboBox, option, QStyle.SubControl.SC_ComboBoxEditField, combo
                ).width()
                self.assertGreaterEqual(
                    text_width,
                    max(combo.fontMetrics().horizontalAdvance(combo.itemText(i)) for i in range(combo.count())),
                )
                window.test_panel.category.setCurrentText("Security Testing")
                combo.setCurrentText("USB-07 - Malformed USB Descriptor Injection")
                self.app.processEvents()
                self.assertEqual(scroll.horizontalScrollBar().maximum(), 0)
                self.assertIn(combo.currentText(), window.test_panel.selection_description.text())
                window.test_panel.category.setCurrentText("Verification & Validation")
                self.app.processEvents()
                with patch.object(window.com_port_panel, "refresh_ports"):
                    window.com_port_panel.device_kind.setCurrentText("USB devices")
                usb = {
                    "name": "Fixture", "vid": "1234", "pid": "5678", "serial": "S",
                    "port": "N/A", "device_id": "USB\\VID_1234&PID_5678\\" + "A" * 100,
                    "selection_key": "USB\\VID_1234&PID_5678\\" + "A" * 100,
                    "discovery": "usb",
                }
                window.com_port_panel._apply_scan(([usb], []), True)
                QTest.qWait(30)
                self.assertEqual(scroll.horizontalScrollBar().maximum(), 0)
                description = window.test_panel.suite_description
                self.assertGreaterEqual(description.height(), description.heightForWidth(description.width()))
                for widget in (window.test_panel.hardware_checkbox, window.test_panel.suite_description,
                               window.test_panel.view_results_btn):
                    with self.subTest(widget=type(widget).__name__):
                        scroll.ensureWidgetVisible(widget, 0, 0)
                        self.app.processEvents()
                        position = widget.mapTo(scroll.viewport(), QPoint(0, 0))
                        self.assertGreaterEqual(position.y(), 0)
                        self.assertLessEqual(position.y() + widget.height(), scroll.viewport().height())
                        self.assertGreaterEqual(position.x(), 0)
                        self.assertLessEqual(position.x() + widget.width(), scroll.viewport().width())
            finally:
                window.close()
                window.deleteLater()
                self.app.processEvents()
                self.app.setStyleSheet(original_style)

    def test_embedded_results_and_dashboard_use_real_run_outcomes(self):
        with patch("core.test_runner.TestHistoryDB"), patch("core.test_runner.ReportGenerator"):
            window = MainWindow()
            try:
                window.show()
                self.app.processEvents()
                self.assertIs(window.output_tabs.currentWidget(), window.log_panel)
                self.assertEqual(window.log_panel.logs.palette().color(QPalette.ColorRole.Base).name(), "#000000")
                self.assertEqual(window.log_panel.logs.palette().color(QPalette.ColorRole.Text).name(), "#ffffff")
                self.assertIs(window.test_panel.suite_panel, window.results_panel)
                self.assertFalse(window.toolbar.start_btn.isEnabled())
                self.assertTrue(window.start_hint.isVisible())
                self.assertIn("Scan and select a device first", window.start_hint.text())
                device = {"port": "COM6", "name": "Fixture", "authorized": "Yes"}
                window.com_port_panel._apply_scan(([device], []), True)
                self.assertTrue(window.toolbar.start_btn.isEnabled())
                self.assertFalse(window.start_hint.isVisible())
                window.test_panel.selected_device = {**device, "discovery": "usb"}
                window.update_actions()
                self.assertFalse(window.toolbar.start_btn.isEnabled())
                self.assertIn("needs a COM port", window.start_hint.text())
                window.test_panel.selected_device = device
                window.test_panel.runner.running = True
                window.update_actions()
                self.assertFalse(window.toolbar.start_btn.isEnabled())
                self.assertFalse(window.start_hint.isVisible())
                window.test_panel.runner.running = False
                window.update_actions()
                window.test_panel.category.setCurrentText("Security Testing")
                self.assertTrue(window.toolbar.start_btn.isEnabled())
                window.test_panel.profile.setCurrentText("USB-02 - USB Driver Exploitation")
                self.assertTrue(window.toolbar.start_btn.isEnabled())
                window.test_panel.profile.setCurrentText("USB-25 - Unauthorized DFU Mode Entry")
                self.assertTrue(window.toolbar.start_btn.isEnabled())
                window.test_panel.category.setCurrentText("Verification & Validation")
                self.assertTrue(window.toolbar.start_btn.isEnabled())
                self.assertEqual(window.dashboard.devices_card.value.text(), "1")
                self.assertEqual(window.dashboard.failed_card.value.text(), "0")
                for status in ("PASS", "FAIL", "BLOCKED", "CANCELLED", "ERROR", "SKIPPED"):
                    window.test_panel.finish_run(status)
                self.assertEqual(window.dashboard.pass_card.value.text(), "1")
                self.assertEqual(window.dashboard.failed_card.value.text(), "1")
                self.assertEqual(window.dashboard.other_card.value.text(), "4")
                self.assertEqual(window.run_status.text(), "Finished: SKIPPED")
                with patch.object(window.test_panel.runner, "start"):
                    window.test_panel.start_test()
                self.assertIs(window.output_tabs.currentWidget(), window.results_panel)
                window.test_panel.update_suite_row({
                    "profile": "Fixture check", "status": "BLOCKED", "duration": 0,
                    "evidence": "Unavailable", "details": ["No access"],
                })
                self.assertEqual(window.results_panel.table.item(0, 1).text(), "BLOCKED")
                self.assertEqual(
                    window.results_panel.table.item(0, 1).background().color().name().upper(),
                    STATUS_COLORS["BLOCKED"],
                )
                window.output_tabs.setCurrentWidget(window.log_panel)
                window.test_panel.update_suite_row({
                    "profile": "Fixture check", "status": "PASS", "duration": 1,
                    "evidence": "Available", "details": ["Checked"],
                })
                self.assertIs(window.output_tabs.currentWidget(), window.log_panel)
                window.test_panel.log_message("Log while results tab is not selected")
                self.assertIn("Log while results tab is not selected", window.log_panel.logs.toPlainText())
                window.test_panel.view_results_btn.click()
                self.assertIs(window.output_tabs.currentWidget(), window.results_panel)
                self.assertEqual(window.results_panel.table.item(0, 1).text(), "PASS")
            finally:
                window.close()
                window.deleteLater()
                self.app.processEvents()


if __name__ == "__main__":
    unittest.main()
