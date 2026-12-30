import unittest
from unittest.mock import MagicMock, patch

from core import findings
from core.hardware_helpers import modbus_crc
from core.findings import (
    Finding, FindingReport, CONFIRMED, INCONCLUSIVE, NOT_AFFECTED,
    ATTACK_SURFACE, VULNERABILITY, CRITICAL, HIGH, MEDIUM, INFO, LOW,
)
from plugins.cdc_security_review import CDCSecurityReview
from plugins.hid_attack_surface_review import HIDAttackSurfaceReview
from plugins.storage_exposure_review import StorageExposureReview


def sink():
    logs = []
    return logs, logs.append


def assert_contract(testcase, result):
    testcase.assertIn(result["status"], ("PASS", "FAIL", "BLOCKED"))
    testcase.assertIsInstance(result["passed"], int)
    testcase.assertIsInstance(result["total"], int)
    testcase.assertIsInstance(result["details"], list)
    testcase.assertLessEqual(result["passed"], result["total"])
    testcase.assertGreaterEqual(result["passed"], 0)


class FindingModelTests(unittest.TestCase):
    def test_confirmed_info_is_not_a_vulnerability(self):
        f = Finding("port open", severity=INFO, status=CONFIRMED)
        self.assertFalse(f.is_vulnerability)
        self.assertEqual(f.tag(), "[INFO]")

    def test_confirmed_medium_is_a_vulnerability(self):
        f = Finding("accepts commands", severity=MEDIUM, status=CONFIRMED)
        self.assertTrue(f.is_vulnerability)
        self.assertEqual(f.tag(), "[VULN]")

    def test_confirmed_attack_surface_is_not_a_vulnerability(self):
        # The core correction: confirming a capability is attack surface,
        # never a vulnerability, regardless of severity.
        f = Finding(
            "keyboard interface present", severity=MEDIUM,
            status=CONFIRMED, category=ATTACK_SURFACE,
        )
        self.assertFalse(f.is_vulnerability)
        self.assertTrue(f.is_attack_surface)
        self.assertEqual(f.tag(), "[SURFACE]")

    def test_attack_surface_does_not_fail_a_review(self):
        logs, logger = sink()
        report = FindingReport(logger)
        report.add(Finding(
            "storage interface present", severity=MEDIUM,
            status=CONFIRMED, category=ATTACK_SURFACE,
        ))
        result = report.result()
        self.assertEqual(result["status"], "PASS")
        self.assertTrue(any("ATTACK_SURFACE" in d for d in result["details"]))

    def test_inconclusive_never_counts_as_vulnerability(self):
        f = Finding("cannot verify", severity=MEDIUM, status=INCONCLUSIVE)
        self.assertFalse(f.is_vulnerability)

    def test_report_fails_only_on_confirmed_vuln(self):
        logs, logger = sink()
        report = FindingReport(logger)
        report.add(Finding("ctx", severity=INFO, status=CONFIRMED))
        report.add(Finding("maybe", severity=MEDIUM, status=INCONCLUSIVE))
        result = report.result()
        self.assertEqual(result["status"], "BLOCKED")

        report.add(Finding("vuln", severity=MEDIUM, status=CONFIRMED))
        result = report.result()
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual((result["passed"], result["total"]), (1, 3))


class CDCActiveProbeTests(unittest.TestCase):
    def setUp(self):
        self.device = {
            "name": "Micro Motion 5700 USB Port (COM6)",
            "vid": "15A2", "pid": "0400", "usb_class": "CDC",
            "port": "COM6", "status": "Connected",
        }

    def test_hardware_off_is_inconclusive_not_a_finding(self):
        logs, logger = sink()
        result = CDCSecurityReview().execute(self.device, logger, use_hardware=False)
        assert_contract(self, result)
        self.assertEqual(result["status"], "BLOCKED")
        self.assertTrue(any("not actively tested" in d.lower() for d in result["details"]))

    def run_modbus_probe(self, response):
        logs, logger = sink()
        serial_port = MagicMock()
        serial_port.read.return_value = response
        with (
            patch("plugins.cdc_security_review._hw.cdc_check", return_value=(True, "port_accessible")),
            patch("serial.Serial", return_value=serial_port),
            patch("core.hardware_helpers.time.sleep"),
        ):
            result = CDCSecurityReview().execute(self.device, logger, use_hardware=True)
        serial_port.write.assert_called_once_with(bytes.fromhex("6f 11 ec 4c"))
        return result, "\n".join(logs)

    @staticmethod
    def modbus_frame(hex_data):
        body = bytes.fromhex(hex_data)
        return body + modbus_crc(body).to_bytes(2, "little")

    def test_modbus_exception_reports_rejection_not_a_successful_read(self):
        result, joined = self.run_modbus_probe(bytes.fromhex("6f 91 01 ed 8d"))
        assert_contract(self, result)
        self.assertEqual(result["status"], "BLOCKED")
        self.assertIn("illegal function", joined.lower())
        self.assertIn("rejected", joined.lower())
        self.assertIn("6f 11 ec 4c", joined)
        self.assertIn("6f 91 01 ed 8d", joined)
        self.assertTrue(any("Illegal Function" in detail for detail in result["details"]))
        self.assertNotIn("answers unauthenticated read-only", joined)
        self.assertNotIn("[SURFACE]", joined)
        self.assertNotIn("[VULN]", joined)

    def test_other_modbus_exception_does_not_claim_unsupported_function(self):
        result, joined = self.run_modbus_probe(self.modbus_frame("6f 91 02"))
        self.assertEqual(result["status"], "BLOCKED")
        self.assertIn("code 0x02", joined)
        self.assertNotIn("illegal function", joined.lower())
        self.assertNotIn("[SURFACE]", joined)

    def test_valid_modbus_identification_reply_is_attack_surface(self):
        result, joined = self.run_modbus_probe(self.modbus_frame("6f 11 02 42 ff"))
        self.assertEqual(result["status"], "PASS")
        self.assertIn("[SURFACE]", joined)
        self.assertIn("identification response", joined.lower())
        self.assertNotIn("[VULN]", joined)

    def test_invalid_modbus_responses_are_inconclusive(self):
        cases = {
            "bad CRC": bytes.fromhex("6f 91 01 ed 00"),
            "wrong address": self.modbus_frame("70 91 01"),
            "wrong function": self.modbus_frame("6f 92 01"),
            "truncated exception": self.modbus_frame("6f 91"),
            "wrong byte count": self.modbus_frame("6f 11 03 42 ff"),
            "too little identification data": self.modbus_frame("6f 11 01 42"),
            "no response": b"",
        }
        for label, response in cases.items():
            with self.subTest(label=label):
                result, joined = self.run_modbus_probe(response)
                self.assertEqual(result["status"], "BLOCKED")
                self.assertIn("[INCONCLUSIVE]", joined)
                self.assertNotIn("[SURFACE]", joined)
                self.assertNotIn("[VULN]", joined)
                if response:
                    self.assertIn(response.hex(" "), joined)

    def test_unparsed_serial_reply_does_not_claim_command_acceptance(self):
        logs, logger = sink()
        profile = {"commands": [{"name": "query", "payload": "VERSION?"}]}
        with (
            patch("plugins.cdc_security_review._hw.cdc_check", return_value=(True, "port_accessible")),
            patch("plugins.cdc_security_review._profiles.find_profile", return_value=profile),
            patch(
                "plugins.cdc_security_review._hw.serial_transaction",
                return_value=(True, {"request": "56", "response": "45", "response_len": 1}),
            ),
        ):
            result = CDCSecurityReview().execute(self.device, logger, use_hardware=True)
        self.assertEqual(result["status"], "BLOCKED")
        self.assertIn("command acceptance is not verified", "\n".join(logs).lower())
        self.assertNotIn("[SURFACE]", "\n".join(logs))

    def test_state_changing_command_requires_optin_and_is_not_sent(self):
        logs, logger = sink()
        profile = {"commands": [
            {"name": "read id", "payload": "hex:6f 11"},
            {"name": "write preset", "payload": "hex:6f 06", "state_changing": True},
        ]}
        with (
            patch("plugins.cdc_security_review._hw.cdc_check", return_value=(True, "port_accessible")),
            patch("plugins.cdc_security_review._profiles.find_profile", return_value=profile),
            patch("plugins.cdc_security_review._profiles.serial_settings", return_value={}),
            patch(
                "plugins.cdc_security_review._hw.serial_transaction",
                return_value=(True, {"request": "6f 11", "response": "6f 91", "response_len": 2}),
            ) as tx,
        ):
            result = CDCSecurityReview().execute(self.device, logger, use_hardware=True)
        assert_contract(self, result)
        # Only the read-only command is sent; the state-changing one is withheld.
        self.assertEqual(tx.call_count, 1)
        joined = "\n".join(logs)
        self.assertIn("opt-in required", joined.lower())
        self.assertEqual(result["status"], "BLOCKED")  # nothing confirmed as a vuln

    def test_state_changing_command_accepted_is_confirmed_vulnerability(self):
        logs, logger = sink()
        device = dict(self.device, active_write_opt_in=True)
        profile = {"commands": [
            {"name": "write preset", "payload": "hex:6f 06", "protocol": "modbus_rtu", "state_changing": True},
        ]}
        with (
            patch("plugins.cdc_security_review._hw.cdc_check", return_value=(True, "port_accessible")),
            patch("plugins.cdc_security_review._profiles.find_profile", return_value=profile),
            patch("plugins.cdc_security_review._profiles.serial_settings", return_value={}),
            patch(
                "plugins.cdc_security_review._hw.serial_transaction",
                return_value=(True, {"request": "6f 06 ..", "response": "6f 06 ok", "response_len": 4, "crc_ok": True}),
            ) as tx,
        ):
            result = CDCSecurityReview().execute(device, logger, use_hardware=True)
        assert_contract(self, result)
        self.assertEqual(tx.call_count, 1)
        joined = "\n".join(logs)
        self.assertEqual(result["status"], "FAIL")
        self.assertIn("[VULN]", joined)
        self.assertIn("state-changing", joined.lower())
        self.assertIn("boundary", joined.lower())

    def test_no_response_is_inconclusive_not_confirmed(self):
        logs, logger = sink()
        with (
            patch("plugins.cdc_security_review._hw.cdc_check", return_value=(True, "port_accessible")),
            patch(
                "plugins.cdc_security_review._hw.serial_transaction",
                return_value=(False, {"error": "no_response", "response_len": 0}),
            ),
        ):
            result = CDCSecurityReview().execute(self.device, logger, use_hardware=True)
        assert_contract(self, result)
        self.assertEqual(result["status"], "BLOCKED")
        self.assertNotIn("accepts and responds", "\n".join(logs))

    def test_unprofiled_device_does_not_send_arbitrary_bytes(self):
        logs, logger = sink()
        unknown = dict(self.device, name="Serial Thing", vid="1234", pid="ABCD")
        with (
            patch("plugins.cdc_security_review._hw.cdc_check", return_value=(True, "port_accessible")),
            patch("plugins.cdc_security_review._hw.serial_transaction") as tx,
        ):
            result = CDCSecurityReview().execute(unknown, logger, use_hardware=True)
            tx.assert_not_called()  # no profile command -> nothing sent
        assert_contract(self, result)
        self.assertTrue(any("not verified" in d.lower() for d in result["details"]))


class HIDActiveProbeTests(unittest.TestCase):
    def setUp(self):
        self.device = {
            "name": "USB Keyboard", "vid": "046D", "pid": "C31C",
            "usb_class": "HID", "status": "Connected",
        }

    def test_boot_keyboard_descriptor_is_attack_surface_not_vulnerability(self):
        logs, logger = sink()
        desc = {"interfaces_available": True, "interfaces": [
            {"bInterfaceNumber": 0, "bInterfaceClass": 0x03, "bInterfaceProtocol": 1},
        ]}
        with patch("plugins.hid_attack_surface_review._hw.read_descriptors", return_value=(True, desc)):
            result = HIDAttackSurfaceReview().execute(self.device, logger, use_hardware=True)
        assert_contract(self, result)
        joined = "\n".join(logs)
        # Confirming a keyboard interface is attack surface, not a vulnerability.
        self.assertEqual(result["status"], "PASS")
        self.assertIn("[SURFACE]", joined)
        self.assertIn("keystroke-injection capable", joined)
        self.assertIn("bInterfaceProtocol=1", joined)
        self.assertNotIn("[VULN]", joined)

    def test_blocked_descriptor_is_inconclusive_not_faked(self):
        logs, logger = sink()
        desc = {"interfaces_available": False, "interfaces": [], "interfaces_error": "NotImplementedError"}
        with patch("plugins.hid_attack_surface_review._hw.read_descriptors", return_value=(True, desc)):
            result = HIDAttackSurfaceReview().execute(self.device, logger, use_hardware=True)
        assert_contract(self, result)
        self.assertEqual(result["status"], "BLOCKED")  # nothing confirmed
        self.assertIn("[INCONCLUSIVE]", "\n".join(logs))
        self.assertNotIn("[VULN]", "\n".join(logs))

    def test_hardware_off_is_potential_based_on_name(self):
        logs, logger = sink()
        result = HIDAttackSurfaceReview().execute(self.device, logger, use_hardware=False)
        assert_contract(self, result)
        self.assertEqual((result["status"], result["passed"]), ("BLOCKED", 0))
        self.assertIn("[POTENTIAL]", "\n".join(logs))
        self.assertIn("not actively verified", "\n".join(logs).lower())

    def test_non_hid_is_not_affected(self):
        logs, logger = sink()
        dev = {"name": "USB Hub", "vid": "1A40", "pid": "0101", "usb_class": "Hub", "status": "Connected"}
        result = HIDAttackSurfaceReview().execute(dev, logger, use_hardware=True)
        assert_contract(self, result)
        self.assertEqual(result["status"], "PASS")


class StorageActiveProbeTests(unittest.TestCase):
    def test_mass_storage_interface_is_attack_surface_not_vulnerability(self):
        logs, logger = sink()
        dev = {"name": "USB Flash Disk", "vid": "0781", "pid": "5567", "usb_class": "Mass Storage", "status": "Connected"}
        desc = {"interfaces_available": True, "interfaces": [
            {"bInterfaceNumber": 0, "bInterfaceClass": 0x08, "bInterfaceSubClass": 6, "bInterfaceProtocol": 0x50},
        ]}
        with patch("plugins.storage_exposure_review._hw.read_descriptors", return_value=(True, desc)):
            result = StorageExposureReview().execute(dev, logger, use_hardware=True)
        assert_contract(self, result)
        joined = "\n".join(logs)
        self.assertEqual(result["status"], "PASS")
        self.assertIn("[SURFACE]", joined)
        self.assertIn("Mass Storage interface", joined)
        self.assertNotIn("[VULN]", joined)

    def test_unverified_storage_is_blocked(self):
        dev = {"name": "USB Flash Disk", "vid": "0781", "pid": "5567", "usb_class": "Mass Storage"}
        with patch("plugins.storage_exposure_review._hw.read_descriptors", return_value=(False, {"error": "x"})):
            for hardware in (False, True):
                with self.subTest(hardware=hardware):
                    result = StorageExposureReview().execute(dev, sink()[1], use_hardware=hardware)
                    self.assertEqual((result["status"], result["passed"]), ("BLOCKED", 0))

    def test_non_storage_not_affected(self):
        logs, logger = sink()
        dev = {"name": "Webcam", "vid": "0BDA", "pid": "5570", "usb_class": "Video", "status": "Connected"}
        result = StorageExposureReview().execute(dev, logger, use_hardware=False)
        assert_contract(self, result)
        self.assertEqual(result["status"], "PASS")


class CommandChannelCaseTests(unittest.TestCase):
    """Active serial security cases (USB-11, 15, 17, 18, 19, 20)."""

    def setUp(self):
        self.device = {
            "name": "Micro Motion 5700 USB Port (COM6)",
            "vid": "15A2", "pid": "0400", "usb_class": "CDC",
            "port": "COM6", "status": "Connected",
        }

    @staticmethod
    def modbus_frame(hex_data):
        body = bytes.fromhex(hex_data)
        return body + modbus_crc(body).to_bytes(2, "little")

    def run_probe(self, case, response, device=None):
        from plugins import security_cases
        logs, logger = sink()
        serial_port = MagicMock()
        serial_port.read.return_value = response
        with (
            patch("plugins.security_cases._hw.cdc_check", return_value=(True, "port_accessible")),
            patch("serial.Serial", return_value=serial_port),
            patch("core.hardware_helpers.time.sleep"),
        ):
            result = case.execute(device or self.device, logger, use_hardware=True)
        return result, "\n".join(logs), serial_port

    def test_hardware_off_is_inconclusive_not_a_finding(self):
        from plugins.security_cases import AuthenticationBypass
        logs, logger = sink()
        result = AuthenticationBypass().execute(self.device, logger, use_hardware=False)
        assert_contract(self, result)
        self.assertEqual(result["status"], "BLOCKED")
        self.assertIn("[INCONCLUSIVE]", "\n".join(logs))
        self.assertIn("not actively tested", "\n".join(logs).lower())

    def test_no_port_is_inconclusive(self):
        from plugins.security_cases import UnauthorizedDeviceAccess
        logs, logger = sink()
        result = UnauthorizedDeviceAccess().execute(dict(self.device, port="N/A"), logger, use_hardware=True)
        assert_contract(self, result)
        self.assertEqual(result["status"], "BLOCKED")
        self.assertIn("[INCONCLUSIVE]", "\n".join(logs))

    def test_valid_identification_reply_is_attack_surface(self):
        from plugins.security_cases import AuthenticationBypass
        result, joined, _ = self.run_probe(AuthenticationBypass(), self.modbus_frame("6f 11 02 42 ff"))
        assert_contract(self, result)
        self.assertEqual(result["status"], "BLOCKED")
        self.assertIn("[SURFACE]", joined)
        self.assertIn("no authentication step", joined)
        self.assertNotIn("[VULN]", joined)

    def test_modbus_exception_is_a_response_not_a_surface(self):
        from plugins.security_cases import UnauthorizedDeviceAccess
        result, joined, _ = self.run_probe(UnauthorizedDeviceAccess(), bytes.fromhex("6f 91 01 ed 8d"))
        self.assertEqual(result["status"], "BLOCKED")
        self.assertIn("Modbus exception", joined)
        self.assertNotIn("[SURFACE]", joined)
        self.assertNotIn("[VULN]", joined)

    def test_key_extraction_sends_nothing_without_a_key_command(self):
        from plugins.security_cases import CryptographicKeyExtraction
        result, joined, serial_port = self.run_probe(CryptographicKeyExtraction(), b"")
        self.assertEqual(result["status"], "BLOCKED")
        self.assertIn("no suitable command", joined.lower())
        serial_port.write.assert_not_called()

    def test_config_change_requires_optin_and_is_not_sent(self):
        from plugins.security_cases import UnauthorizedConfigurationChanges
        logs, logger = sink()
        profile = {"commands": [
            {"name": "write preset", "payload": "hex:6f 06", "state_changing": True},
        ]}
        with (
            patch("plugins.security_cases._hw.cdc_check", return_value=(True, "port_accessible")),
            patch("plugins.security_cases._profiles.find_profile", return_value=profile),
            patch("plugins.security_cases._profiles.serial_settings", return_value={}),
            patch("plugins.security_cases._hw.serial_transaction") as tx,
        ):
            result = UnauthorizedConfigurationChanges().execute(self.device, logger, use_hardware=True)
        assert_contract(self, result)
        tx.assert_not_called()
        self.assertEqual(result["status"], "BLOCKED")
        self.assertIn("opt-in required", "\n".join(logs).lower())

    def test_config_change_accepted_under_optin_is_confirmed_vulnerability(self):
        from plugins.security_cases import UnauthorizedConfigurationChanges
        logs, logger = sink()
        device = dict(self.device, active_write_opt_in=True)
        profile = {"commands": [
            {"name": "write preset", "payload": "hex:6f 06", "protocol": "modbus_rtu", "state_changing": True},
        ]}
        with (
            patch("plugins.security_cases._hw.cdc_check", return_value=(True, "port_accessible")),
            patch("plugins.security_cases._profiles.find_profile", return_value=profile),
            patch("plugins.security_cases._profiles.serial_settings", return_value={}),
            patch("plugins.security_cases._hw.serial_transaction",
                  return_value=(True, {"request": "6f 06", "response": "6f 06 ok", "response_len": 4, "crc_ok": True})) as tx,
        ):
            result = UnauthorizedConfigurationChanges().execute(device, logger, use_hardware=True)
        assert_contract(self, result)
        self.assertEqual(tx.call_count, 1)
        joined = "\n".join(logs)
        self.assertEqual(result["status"], "FAIL")
        self.assertIn("[VULN]", joined)
        self.assertIn("without authentication", joined.lower())

    def test_unauthenticated_reachability_alone_can_pass(self):
        from plugins.security_cases import UnauthorizedDeviceAccess
        result, joined, _ = self.run_probe(UnauthorizedDeviceAccess(), self.modbus_frame("6f 11 02 42 ff"))
        self.assertEqual(result["status"], "PASS")
        self.assertIn("[SURFACE]", joined)

    def test_write_replies_in_both_reviews(self):
        from plugins.security_cases import UnauthorizedConfigurationChanges
        request = self.modbus_frame("6f 10 00 01 00 01 02 00 01")
        modbus = {"name": "w", "payload": request, "protocol": "modbus_rtu", "state_changing": True}
        plain = {"name": "w", "payload": "SET", "state_changing": True}
        expected = dict(plain, expect="OK")
        cases = (
            ("rejected", modbus, self.modbus_frame("6f 90 01"), "PASS", "rejected"),
            ("ambiguous exception", modbus, self.modbus_frame("6f 90 05"), "BLOCKED", "verified"),
            ("bad crc", modbus, b"\x6f\x10\x00\x01\x00\x01\x00\x00", "BLOCKED", "verified"),
            ("echo only", modbus, request, "BLOCKED", "verified"),
            ("silence", modbus, b"", "BLOCKED", "verified"),
            ("unknown text", plain, b"ERROR", "BLOCKED", "verified"),
            ("wrong ack", expected, b"ERROR", "BLOCKED", "verified"),
            ("modbus ack", modbus, self.modbus_frame("6f 10 00 01 00 01"), "FAIL", "[VULN]"),
            ("text ack", expected, b"OK", "FAIL", "[VULN]"),
        )
        device = dict(self.device, active_write_opt_in=True)
        for label, command, response, status, text in cases:
            for review in (UnauthorizedConfigurationChanges(), CDCSecurityReview()):
                with self.subTest(label=label, review=review.name), patch(
                    "core.device_profile.find_profile", return_value={"commands": [command]}
                ), patch("core.hardware_helpers.cdc_check", return_value=(True, "open")):
                    result, joined, _ = self.run_probe(review, response, device)
                    self.assertEqual(result["status"], status)
                    self.assertIn(text, joined)
                    if status != "FAIL":
                        self.assertNotIn("[VULN]", joined)


class DescriptorEvidenceCaseTests(unittest.TestCase):
    """Read-only descriptor-evidence cases (USB-02, 03, 04, 22)."""

    DEVICE = {"name": "Dev", "vid": "15A2", "pid": "0400", "serial": "SN-1",
              "usb_backed": True, "status": "Connected"}

    def collect(self, plugin, info):
        from core import test_suite
        logs, logger = sink()
        with (
            patch("plugins.security_descriptor_evidence.refresh_device"),
            patch("plugins.security_descriptor_evidence.verify_unique_usb_serial"),
            patch("plugins.security_descriptor_evidence.read_descriptors", return_value=(True, info)),
        ):
            result = plugin.execute(self.DEVICE, logger, use_hardware=True)
        return result, "\n".join(logs)

    def base_info(self, **extra):
        info = {"strings": {"serial_number": "SN-1"}, "idVendor": "0x15a2", "idProduct": "0x400",
                "bcdDevice": "2.00", "interfaces_available": True, "interfaces": []}
        info.update(extra)
        return info

    def test_driver_exploitation_lists_bound_classes(self):
        from plugins.security_descriptor_evidence import DriverExploitationEvidence
        info = self.base_info(interfaces=[{"bInterfaceClass": 0x02}, {"bInterfaceClass": 0x0A}])
        result, joined = self.collect(DriverExploitationEvidence(), info)
        self.assertEqual(result["status"], "BLOCKED")
        self.assertIn("0x02", joined)
        self.assertIn("CDC", joined)
        self.assertIn("not verified", joined.lower())

    def test_impersonation_reports_self_asserted_identity(self):
        from plugins.security_descriptor_evidence import DeviceImpersonationEvidence
        result, joined = self.collect(DeviceImpersonationEvidence(), self.base_info())
        self.assertEqual(result["status"], "BLOCKED")
        self.assertIn("self-asserted", joined.lower())
        self.assertIn("SN-1", joined)

    def test_firmware_downgrade_records_version_without_attempting(self):
        from plugins.security_descriptor_evidence import FirmwareDowngradeEvidence
        result, joined = self.collect(FirmwareDowngradeEvidence(), self.base_info())
        self.assertEqual(result["status"], "BLOCKED")
        self.assertIn("2.00", joined)
        self.assertIn("no downgrade was attempted", joined.lower())

    def test_firmware_update_detects_dfu_interface(self):
        from plugins.security_descriptor_evidence import FirmwareUpdateEvidence
        info = self.base_info(interfaces=[{"bInterfaceNumber": 1, "bInterfaceClass": 0xFE,
                                           "bInterfaceSubClass": 0x01, "bInterfaceProtocol": 1}])
        result, joined = self.collect(FirmwareUpdateEvidence(), info)
        self.assertEqual(result["status"], "BLOCKED")
        self.assertIn("firmware-update (DFU)", joined)


class CrashSafetyTests(unittest.TestCase):
    DEVICES = [
        {"name": "Micro Motion (COM6)", "vid": "15A2", "pid": "0400", "usb_class": "CDC", "port": "COM6", "status": "Connected"},
        {"name": "USB Keyboard", "vid": "046D", "pid": "C31C", "usb_class": "HID", "status": "Connected"},
        {"name": "USB Flash Disk", "vid": "0781", "pid": "5567", "usb_class": "Mass Storage", "status": "Connected"},
        {},  # empty device record must not crash
    ]

    def test_reviews_never_crash(self):
        reviews = [CDCSecurityReview(), HIDAttackSurfaceReview(), StorageExposureReview()]
        # Force hardware helpers to behave as if nothing is attached.
        with (
            patch("plugins.cdc_security_review._hw.cdc_check", return_value=(False, "open_failed")),
            patch("plugins.cdc_security_review._hw.serial_transaction", return_value=(False, {"response_len": 0, "error": "no_response"})),
            patch("plugins.hid_attack_surface_review._hw.read_descriptors", return_value=(False, {"error": "pyusb_missing"})),
            patch("plugins.storage_exposure_review._hw.read_descriptors", return_value=(False, {"error": "pyusb_missing"})),
        ):
            for review in reviews:
                for dev in self.DEVICES:
                    for hw in (False, True):
                        logs, logger = sink()
                        result = review.execute(dev, logger, use_hardware=hw)
                        assert_contract(self, result)


if __name__ == "__main__":
    unittest.main()


class ModbusClassifierTests(unittest.TestCase):
    """The shared Modbus classifier accepts register reads, not only Report Slave ID."""

    @staticmethod
    def frame(hex_data):
        body = bytes.fromhex(hex_data)
        return (body + modbus_crc(body).to_bytes(2, "little")).hex(" ")

    def classify(self, request_hex, response_frame_hex):
        request = self.frame(request_hex)
        return CDCSecurityReview._classify_modbus_response(
            {"request": request, "response": response_frame_hex, "crc_ok": True}
        )

    def test_read_holding_registers_data_is_identification(self):
        # addr 1, func 0x03, byte count 2, two data bytes
        outcome, _ = self.classify("01 03 00 00 00 01", self.frame("01 03 02 12 34"))
        self.assertEqual(outcome, "identification")

    def test_read_input_registers_data_is_identification(self):
        outcome, description = self.classify("01 04 00 00 00 01", self.frame("01 04 02 ab cd"))
        self.assertEqual(outcome, "identification")
        self.assertIn("0x04", description)

    def test_register_read_exception_is_reported(self):
        outcome, description = self.classify("01 03 00 00 00 01", self.frame("01 83 02"))
        self.assertEqual(outcome, "exception")
        self.assertIn("0x02", description)

    def test_report_slave_id_still_classifies(self):
        outcome, description = self.classify("6f 11", self.frame("6f 11 02 42 ff"))
        self.assertEqual(outcome, "identification")
        self.assertIn("identification", description.lower())

    def test_unknown_function_is_unsupported(self):
        outcome, description = self.classify("01 06 00 00 00 01", self.frame("01 06 00 00 00 01"))
        self.assertEqual(outcome, "invalid")
        self.assertIn("Unsupported", description)
