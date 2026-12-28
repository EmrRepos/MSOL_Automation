import threading
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from core import reconnect_cycles
from core.hardware_helpers import serial_receive
from core.test_runner import TestRunner
from plugins.cdc_test import CDCValidationTest
from plugins.reconnect_test import ReconnectValidationTest
from plugins.stability_test import StabilityValidationTest
from plugins.security_descriptor_evidence import DFUEntryEvidence
from plugins.usb_protocol_fuzzing import USBProtocolFuzzing


DEVICE = {
    "name": "Test device", "port": "COM6", "vid": "1234", "pid": "5678",
    "serial": "device-1", "usb_class": "CDC",
}


class ReconnectTests(unittest.TestCase):
    def test_both_profiles_require_51_observed_disconnects_and_reconnects(self):
        port = SimpleNamespace(device="COM6")
        for plugin in (ReconnectValidationTest, StabilityValidationTest):
            with self.subTest(plugin=plugin), \
                 patch("core.reconnect_cycles.refresh_device") as refresh, \
                 patch("core.reconnect_cycles.list_ports.comports",
                       side_effect=[item for _ in range(51) for item in ([], [port])]) as ports:
                phases = []
                result = plugin().execute(DEVICE, Mock(), True, phase_callback=phases.append)
                self.assertEqual(result["status"], "PASS")
                self.assertEqual((result["passed"], result["total"]), (51, 51))
                self.assertEqual(ports.call_count, 102)
                self.assertEqual(refresh.call_count, 52)
                self.assertEqual(len(phases), 102)

    def test_identity_change_and_cancellation_do_not_pass(self):
        port = SimpleNamespace(device="COM6")
        with patch("core.reconnect_cycles.refresh_device", side_effect=[DEVICE, ConnectionError("replaced")]), \
             patch("core.reconnect_cycles.list_ports.comports", side_effect=[[], [port]]):
            result = ReconnectValidationTest().execute(DEVICE, Mock(), True)
        self.assertEqual(result["status"], "FAIL")
        self.assertIn("replaced", " ".join(result["details"]))
        cancel = threading.Event()
        cancel.set()
        with patch("core.reconnect_cycles.refresh_device"):
            result = StabilityValidationTest().execute(DEVICE, Mock(), True, cancel)
        self.assertEqual(result["status"], "CANCELLED")
        self.assertEqual(result["passed"], 0)

    def test_metadata_mode_does_not_claim_reconnects(self):
        result = ReconnectValidationTest().execute(DEVICE, Mock(), False)
        self.assertEqual(result["status"], "BLOCKED")

    def test_disconnect_timeout_fails_instead_of_counting_cached_presence(self):
        port = SimpleNamespace(device="COM6")
        with patch("core.reconnect_cycles.refresh_device"), \
             patch("core.reconnect_cycles.list_ports.comports", return_value=[port]), \
             patch("core.reconnect_cycles.time.monotonic", side_effect=[0, 121]):
            result = ReconnectValidationTest().execute(DEVICE, Mock(), True)
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(result["passed"], 0)
        self.assertIn("timed out", " ".join(result["details"]))


class PassiveCDCTests(unittest.TestCase):
    def test_serial_read_never_writes_and_returns_actual_bytes(self):
        connection = Mock()
        connection.read.side_effect = [b"\x42", b"\x99"]
        connection.in_waiting = 1
        with patch("serial.Serial") as serial:
            serial.return_value.__enter__.return_value = connection
            data, error = serial_receive("COM6", 115200, 1, 256)
        self.assertEqual(data, b"\x42\x99")
        self.assertIsNone(error)
        connection.write.assert_not_called()
        connection.reset_input_buffer.assert_not_called()

    def test_received_bytes_are_reported_but_silence_and_errors_are_blocked(self):
        plugin = CDCValidationTest()
        for data, error, expected in ((b"\x42\x99", None, "PASS"), (b"", None, "BLOCKED"),
                                      (b"", "port busy", "BLOCKED")):
            with self.subTest(expected=expected, error=error), \
                 patch("plugins.cdc_test.device_profile.find_profile", return_value=None), \
                 patch("plugins.cdc_test.hardware_helpers.serial_receive", return_value=(data, error)):
                result = plugin.execute(DEVICE, Mock(), True)
                self.assertEqual(result["status"], expected)
                if data:
                    self.assertIn("42 99", " ".join(result["details"]))
        self.assertEqual(plugin.execute(DEVICE, Mock(), False)["status"], "BLOCKED")


class SecurityDescriptorEvidenceTests(unittest.TestCase):
    def test_no_hardware_or_unverifiable_identity_never_collects_evidence(self):
        plugin = DFUEntryEvidence()
        with patch("plugins.security_descriptor_evidence.read_descriptors") as read:
            self.assertEqual(plugin.execute(DEVICE, Mock(), False)["status"], "BLOCKED")
            self.assertEqual(plugin.execute(dict(DEVICE, serial="N/A"), Mock(), True)["status"], "BLOCKED")
            read.assert_not_called()
        logger = Mock()
        with patch("plugins.security_descriptor_evidence.refresh_device"), \
             patch("plugins.security_descriptor_evidence.verify_unique_usb_serial"), \
             patch("plugins.security_descriptor_evidence.read_descriptors") as read:
            def other_device(vid, pid, log, **kwargs):
                log("other device descriptor")
                return True, {"strings": {"serial_number": "other"}}
            read.side_effect = other_device
            result = plugin.execute(DEVICE, logger, True)
        self.assertEqual(result["status"], "BLOCKED")
        self.assertNotIn("other device descriptor", str(logger.call_args_list))
        self.assertIn("does not match", result["details"][0])

    def test_device_loss_after_read_discards_evidence(self):
        with patch("plugins.security_descriptor_evidence.refresh_device",
                   side_effect=[DEVICE, ConnectionError("Device removed")]), \
             patch("plugins.security_descriptor_evidence.verify_unique_usb_serial"), \
             patch("plugins.security_descriptor_evidence.read_descriptors",
                   return_value=(True, {"strings": {"serial_number": "device-1"}})):
            result = DFUEntryEvidence().execute(DEVICE, Mock(), True)
        self.assertEqual(result["status"], "BLOCKED")
        self.assertIn("removed", result["details"][0])

    def test_non_com_device_uses_usb_identity_and_ambiguous_identity_blocks_io(self):
        device = dict(DEVICE, port="N/A", discovery="usb", device_id="USB\\fixture")
        with patch("plugins.security_descriptor_evidence.refresh_usb_device") as refresh, \
             patch("plugins.security_descriptor_evidence.verify_unique_usb_serial",
                   side_effect=ConnectionError("ambiguous")) as unique, \
             patch("plugins.security_descriptor_evidence.read_descriptors") as read:
            result = DFUEntryEvidence().execute(device, Mock(), True)
        self.assertIn("ambiguous", result["details"][0])
        refresh.assert_called_once_with(device)
        unique.assert_called_once_with(device)
        read.assert_not_called()

    def test_runner_exports_blocked_security_evidence(self):
        descriptors = {
            "idVendor": "0x1234", "idProduct": "0x5678",
            "strings": {"serial_number": "device-1"},
            "interfaces_available": True, "interfaces": [],
        }
        with patch("core.test_runner.TestHistoryDB"), \
             patch("core.test_runner.ReportGenerator") as reporter, \
             patch("core.test_runner.AUTO_FINISH_DELAY_SECONDS", 0), \
             patch("plugins.security_descriptor_evidence.refresh_device"), \
             patch("plugins.security_descriptor_evidence.verify_unique_usb_serial"), \
             patch("plugins.security_descriptor_evidence.read_descriptors", return_value=(True, descriptors)):
            runner = TestRunner()
            finished = Mock()
            runner.start(DFUEntryEvidence.name, DEVICE, Mock(), Mock(),
                         use_hardware=True, finished_callback=finished)
            runner.worker_thread.join(10)
        self.assertFalse(runner.running)
        finished.assert_called_once_with("BLOCKED")
        report = reporter.return_value.export_suite.call_args.args[0]
        self.assertEqual(report["status"], "BLOCKED")
        self.assertIn("Observed 0 DFU interface", " ".join(report["results"][0]["details"]))

    def test_interface_evidence_reports_observed_classes_without_claiming_attack(self):
        descriptors = {
            "strings": {"serial_number": "device-1"}, "interfaces_available": True,
            "interfaces": [
                {"bInterfaceNumber": 1, "bInterfaceClass": 3, "bInterfaceSubClass": 1, "bInterfaceProtocol": 1},
                {"bInterfaceNumber": 2, "bInterfaceClass": 8, "bInterfaceSubClass": 6, "bInterfaceProtocol": 80},
                {"bInterfaceNumber": 3, "bInterfaceClass": 254, "bInterfaceSubClass": 1, "bInterfaceProtocol": 2},
                {"bInterfaceNumber": 4, "bInterfaceClass": 254, "bInterfaceSubClass": 2, "bInterfaceProtocol": 0},
            ],
        }
        cases = (
            (DFUEntryEvidence, "DFU", "Interface 3"),
        )
        for plugin, label, interface in cases:
            with self.subTest(case=plugin.name), \
                 patch("plugins.security_descriptor_evidence.refresh_device"), \
                 patch("plugins.security_descriptor_evidence.verify_unique_usb_serial"), \
                 patch("plugins.security_descriptor_evidence.read_descriptors", return_value=(True, descriptors)):
                result = plugin().execute(DEVICE, Mock(), True)
                self.assertEqual(result["status"], "BLOCKED")
                details = " ".join(result["details"])
                self.assertIn(f"Observed 1 {label} interface", details)
                self.assertIn(interface, details)
                self.assertIn("attack behavior", details)
                self.assertNotIn("Interface 4", details)

    def test_unavailable_or_missing_interfaces_do_not_prove_security(self):
        plugin = DFUEntryEvidence()
        for available, interfaces, expected in (
            (False, [], "unavailable"),
            (True, [], "Observed 0 DFU interface"),
        ):
            info = {"strings": {"serial_number": "device-1"},
                    "interfaces_available": available, "interfaces": interfaces}
            with self.subTest(available=available), \
                 patch("plugins.security_descriptor_evidence.refresh_device"), \
                 patch("plugins.security_descriptor_evidence.verify_unique_usb_serial"), \
                 patch("plugins.security_descriptor_evidence.read_descriptors", return_value=(True, info)):
                result = plugin.execute(DEVICE, Mock(), True)
                self.assertEqual(result["status"], "BLOCKED")
                self.assertIn(expected, " ".join(result["details"]))


class USBProtocolFuzzingTests(unittest.TestCase):
    def setUp(self):
        import usb.core

        self.usb_device = Mock(spec=usb.core.Device)
        self.usb_device.iSerialNumber = 1
        self.usb_device.ctrl_transfer.return_value = b"\x01\xff"
        patches = (
            patch("plugins.usb_protocol_fuzzing.refresh_device"),
            patch("plugins.usb_protocol_fuzzing.verify_unique_usb_serial"),
            patch("plugins.usb_protocol_fuzzing.get_usb_backend", return_value=object()),
            patch("usb.core.find", return_value=[self.usb_device]),
            patch("usb.util.get_string", return_value="device-1"),
            patch("usb.util.dispose_resources"),
        )
        self.mocks = [p.start() for p in patches]
        for item in patches:
            self.addCleanup(item.stop)

    def test_sends_exactly_100_bounded_requests_and_reports_real_responses(self):
        logger = Mock()
        phases = []
        result = USBProtocolFuzzing().execute(DEVICE, logger, True, phase_callback=phases.append)
        self.assertEqual(result["status"], "BLOCKED")
        self.assertEqual(result["total"], 100)
        self.assertIn("100 responses, 0 reported stalls", " ".join(result["details"]))
        calls = self.usb_device.ctrl_transfer.call_args_list
        self.assertEqual(len(calls), 100)
        self.assertEqual([call.args for call in calls],
                         [(0x80, 0x06, 0x0100, i + 1, 18) for i in range(100)])
        self.assertTrue(all(call.kwargs == {"timeout": 1000} for call in calls))
        self.assertEqual(len(phases), 100)
        self.assertIn("01 ff", str(logger.call_args_list))
        self.mocks[-1].assert_called_once_with(self.usb_device)

    def test_stall_is_recorded_but_unexpected_error_stops_immediately(self):
        import errno
        import usb.core

        self.usb_device.ctrl_transfer.side_effect = [
            usb.core.USBError("stalled", errno=errno.EPIPE),
            usb.core.USBError("device unavailable"),
        ]
        result = USBProtocolFuzzing().execute(DEVICE, Mock(), True)
        self.assertEqual(result["status"], "BLOCKED")
        self.assertEqual(result["total"], 2)
        self.assertEqual(self.usb_device.ctrl_transfer.call_count, 2)
        self.assertIn("device unavailable", " ".join(result["details"]))

    def test_identity_failures_and_metadata_mode_never_send_requests(self):
        plugin = USBProtocolFuzzing()
        self.assertEqual(plugin.execute(DEVICE, Mock(), False)["status"], "BLOCKED")
        self.assertEqual(plugin.execute(dict(DEVICE, serial="N/A"), Mock(), True)["status"], "BLOCKED")
        self.mocks[4].return_value = "other-device"
        self.assertEqual(plugin.execute(DEVICE, Mock(), True)["status"], "BLOCKED")
        self.usb_device.ctrl_transfer.assert_not_called()

    def test_cancellation_stops_before_next_transfer(self):
        cancel = threading.Event()

        def transfer(*args, **kwargs):
            cancel.set()
            return b""

        self.usb_device.ctrl_transfer.side_effect = transfer
        result = USBProtocolFuzzing().execute(DEVICE, Mock(), True, cancel_event=cancel)
        self.assertEqual(result["status"], "CANCELLED")
        self.assertEqual(result["total"], 1)
        self.usb_device.ctrl_transfer.assert_called_once()

    def test_identity_loss_stops_without_another_request(self):
        self.mocks[0].side_effect = [DEVICE, DEVICE, DEVICE, ConnectionError("device removed")]
        result = USBProtocolFuzzing().execute(DEVICE, Mock(), True)
        self.assertEqual(result["status"], "BLOCKED")
        self.assertEqual(result["total"], 1)
        self.assertIn("device removed", " ".join(result["details"]))
        self.usb_device.ctrl_transfer.assert_called_once()

    def test_runner_exports_live_observations(self):
        from PySide6.QtCore import QBuffer, QByteArray, QIODevice
        from PySide6.QtPdf import QPdfDocument
        from PySide6.QtWidgets import QApplication

        app = QApplication.instance() or QApplication([])
        with tempfile.TemporaryDirectory() as folder:
            base = Path(folder) / "fuzz-report"
            with patch("core.test_runner.TestHistoryDB"), \
                 patch("core.report_generator.ReportGenerator.reserve_pair", return_value=base), \
                 patch("core.test_runner.AUTO_FINISH_DELAY_SECONDS", 0):
                runner = TestRunner()
                finished = Mock()
                runner.start(USBProtocolFuzzing.name, DEVICE, Mock(), Mock(),
                             use_hardware=True, finished_callback=finished)
                runner.worker_thread.join(20)
            self.assertFalse(runner.running)
            finished.assert_called_once_with("BLOCKED")
            pdf_data = QBuffer()
            pdf_data.setData(QByteArray(base.with_suffix(".pdf").read_bytes()))
            self.assertTrue(pdf_data.open(QIODevice.OpenModeFlag.ReadOnly))
            pdf = QPdfDocument()
            pdf.load(pdf_data)
            self.assertEqual(pdf.status(), QPdfDocument.Status.Ready)
            text = "\n".join(pdf.getAllText(page).text() for page in range(pdf.pageCount()))
            pdf.close()
            pdf_data.close()
            self.assertIn("100 responses", text)
            self.assertIn("01 ff", text)
            csv_text = base.with_suffix(".csv").read_text(encoding="utf-8")
            self.assertIn("100 responses", csv_text)
            self.assertIn("01 ff", csv_text)


class MalformedDescriptorInjectionTests(unittest.TestCase):
    def setUp(self):
        import usb.core
        from plugins.malformed_descriptor_injection import MALFORMED_REQUESTS

        self.request_count = len(MALFORMED_REQUESTS)
        self.usb_device = Mock(spec=usb.core.Device)
        self.usb_device.iSerialNumber = 1
        self.usb_device.ctrl_transfer.return_value = b"\x12\x01"
        patches = (
            patch("plugins.malformed_descriptor_injection.refresh_device"),
            patch("plugins.malformed_descriptor_injection.verify_unique_usb_serial"),
            patch("plugins.malformed_descriptor_injection.get_usb_backend", return_value=object()),
            patch("usb.core.find", return_value=[self.usb_device]),
            patch("usb.util.get_string", return_value="device-1"),
            patch("usb.util.dispose_resources"),
        )
        self.mocks = [p.start() for p in patches]
        for item in patches:
            self.addCleanup(item.stop)

    def test_sends_the_bounded_malformed_set_and_records_responses(self):
        from plugins.malformed_descriptor_injection import MalformedDescriptorInjection, MALFORMED_REQUESTS

        logger = Mock()
        phases = []
        result = MalformedDescriptorInjection().execute(DEVICE, logger, True, phase_callback=phases.append)
        self.assertEqual(result["status"], "BLOCKED")
        self.assertEqual(result["total"], self.request_count)
        calls = self.usb_device.ctrl_transfer.call_args_list
        self.assertEqual(len(calls), self.request_count)
        self.assertEqual([call.args for call in calls],
                         [req[1:] for req in MALFORMED_REQUESTS])
        self.assertTrue(all(call.kwargs == {"timeout": 1000} for call in calls))
        self.assertEqual(len(phases), self.request_count)

    def test_metadata_mode_and_missing_serial_send_nothing(self):
        from plugins.malformed_descriptor_injection import MalformedDescriptorInjection

        plugin = MalformedDescriptorInjection()
        self.assertEqual(plugin.execute(DEVICE, Mock(), False)["status"], "BLOCKED")
        self.assertEqual(plugin.execute(dict(DEVICE, serial="N/A"), Mock(), True)["status"], "BLOCKED")
        self.usb_device.ctrl_transfer.assert_not_called()


if __name__ == "__main__":
    unittest.main()
