import unittest
from unittest.mock import Mock, patch

from core import device_profile
from core.hardware_helpers import modbus_crc, serial_receive
from plugins.cdc_security_review import CDCSecurityReview
from plugins.enumeration_stress_test import EnumerationStressTest
from plugins.serial_comm_test import SerialCommunicationTest

DEVICE = {"name": "Fixture", "port": "COM99", "vid": "15A2", "pid": "0400", "status": "Connected"}


def frame(data):
    data = bytes.fromhex(data)
    return data + modbus_crc(data).to_bytes(2, "little")


def profile(**serial):
    return {"name": "Fixture", "serial": {"settle": 0, **serial}, "commands": [{
        "name": "Slave ID", "payload": "hex:6f 11", "append_crc": True, "protocol": "modbus_rtu",
    }]}


class ModbusReplyTests(unittest.TestCase):
    def execute(self, response):
        connection = Mock(in_waiting=0)
        connection.read.return_value = response
        with patch("serial.Serial", return_value=connection):
            return SerialCommunicationTest().execute(DEVICE, Mock(), True, profile=profile())

    def test_matching_replies_pass_with_or_without_echo(self):
        for reply in (frame("6f1102aaff"), frame("6f9101")):
            for echo in (b"", frame("6f11")):
                with self.subTest(reply=reply, echo=echo):
                    self.assertEqual(self.execute(echo + reply)["status"], "PASS")

    def test_exception_is_identified(self):
        self.assertIn("Modbus exception 0x01", self.execute(frame("6f9101"))["details"][-1])

    def test_unrelated_or_invalid_replies_fail(self):
        for response, reason in (
            (frame("6f11"), "only_request_echo_received"),
            (frame("011102aaff"), "wrong_slave_address"),
            (frame("6f0302aaff"), "wrong_function_code"),
            (frame("6f1105aaff"), "byte_count_mismatch"),
            (frame("6f1102aaff")[:-1] + b"\x00", "crc_mismatch"),
            (b"\x6f\x11", "response_too_short"),
            (b"", "no_response"),
        ):
            with self.subTest(reason=reason):
                result = self.execute(response)
                self.assertEqual(result["status"], "FAIL")
                self.assertIn(reason, result["details"][-1])

    def test_shipped_micro_motion_profile_uses_modbus_validation(self):
        command = device_profile.commands(device_profile.find_profile(DEVICE))[0]
        self.assertEqual(command["protocol"], "modbus_rtu")


class GenericModbusFallbackTests(unittest.TestCase):
    def test_generic_modbus_profile_is_read_only(self):
        probes = device_profile.fallback_commands()
        self.assertTrue(probes)
        for command in probes:
            self.assertEqual(command["protocol"], "modbus_rtu")
            self.assertNotEqual(command.get("read_only"), False)
            self.assertFalse(command.get("state_changing"))
            self.assertFalse(command.get("write"))

    def test_resolve_commands_keeps_device_specific_commands(self):
        own = [{"name": "own", "payload": "hex:01 03"}]
        resolved = device_profile.resolve_commands({"commands": own})
        self.assertEqual([c["name"] for c in resolved], ["own"])

    def test_resolve_commands_falls_back_when_profile_has_no_commands(self):
        logs = []
        resolved = device_profile.resolve_commands({"commands": []}, logs.append, allow_fallback=True)
        self.assertEqual(resolved, device_profile.fallback_commands())
        self.assertTrue(any("fallback" in line.lower() for line in logs))

    def test_discovered_device_without_profile_gets_fallback_probes(self):
        # A brand-new device has only a command-free discovered profile; the
        # serial security cases should still have read-only probes to send.
        device = {"vid": "aaaa", "pid": "bbbb", "port": "COM50"}
        self.assertEqual(device_profile.resolve_commands(device_profile.find_profile(device)), [])
        resolved = device_profile.resolve_commands(
            device_profile.find_profile(device), allow_fallback=True)
        self.assertEqual(resolved, device_profile.fallback_commands())


class SerialFramingTests(unittest.TestCase):
    def assert_framing(self, factory):
        self.assertTrue(factory.call_args_list)
        for call in factory.call_args_list:
            self.assertEqual((call.kwargs["bytesize"], call.kwargs["parity"], call.kwargs["stopbits"]), (7, "E", 2))

    def test_profile_framing_reaches_every_serial_open(self):
        custom = profile(bytesize=7, parity="E", stopbits=2)
        connection = Mock(in_waiting=0)
        connection.read.return_value = b""
        for plugin in (SerialCommunicationTest, CDCSecurityReview):
            with self.subTest(plugin=plugin.name), patch("serial.Serial", return_value=connection) as factory, \
                    patch("core.device_profile.find_profile", return_value=custom):
                plugin().execute(DEVICE, Mock(), True)
                self.assert_framing(factory)

    def test_passive_receive_uses_framing(self):
        with patch("serial.Serial") as factory:
            factory.return_value.__enter__.return_value.read.return_value = b""
            factory.return_value.__enter__.return_value.in_waiting = 0
            serial_receive("COM99", 9600, 1, 16, **device_profile.line_settings(
                device_profile.serial_settings(profile(bytesize=7, parity="E", stopbits=2))))
        self.assert_framing(factory)

    def test_default_framing_is_8n1(self):
        self.assertEqual(device_profile.line_settings(device_profile.serial_settings(None)),
                         {"bytesize": 8, "parity": "N", "stopbits": 1})


class NoFalsePassTests(unittest.TestCase):
    def test_checks_without_hardware_are_blocked(self):
        for plugin in (EnumerationStressTest, SerialCommunicationTest):
            with self.subTest(plugin=plugin.name):
                logs = []
                result = plugin().execute(DEVICE, logs.append, False)
                self.assertEqual((result["status"], result["passed"]), ("BLOCKED", 0))
                self.assertFalse(any("Cycle" in line for line in logs))

    def test_stress_reads_descriptors_on_every_cycle(self):
        for outcomes, status in (([True] * 10, "PASS"), ([True] * 9 + [False], "FAIL")):
            with self.subTest(status=status), patch(
                "core.hardware_helpers.read_descriptors", side_effect=[(ok, {}) for ok in outcomes]
            ) as read:
                self.assertEqual(EnumerationStressTest().execute(DEVICE, Mock(), True)["status"], status)
                self.assertEqual(read.call_count, 10)

    def test_stress_without_usb_identity_is_blocked(self):
        with patch("core.hardware_helpers.read_descriptors") as read:
            result = EnumerationStressTest().execute({**DEVICE, "vid": "N/A"}, Mock(), True)
        self.assertEqual(result["status"], "BLOCKED")
        read.assert_not_called()


if __name__ == "__main__":
    unittest.main()
