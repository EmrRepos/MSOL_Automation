"""Tests for the Windows USB hub-IOCTL descriptor reader and its integration.

The IOCTL calls themselves need real Windows USB hardware, so these tests cover
the pure descriptor parsing and the merge into the shape the Standard USB
Validation suite consumes -- using a synthetic Micro Motion 5700 descriptor
tree built from its real ``lsusb -v`` output.
"""

import os
import sys
import unittest
from copy import deepcopy

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from core import win_usb_descriptors as w
from core import hardware_helpers
from core import report_generator
from core import test_suite


# Micro Motion 5700 configuration descriptor (from lsusb -v): CDC Communications
# interface (interrupt EP 0x81) + CDC Data interface (bulk EP 0x82 IN / 0x03 OUT).
MICRO_MOTION_CONFIG = bytes([
    0x09, 0x02, 0x43, 0x00, 0x02, 0x01, 0x00, 0xC0, 0x32,
    0x09, 0x04, 0x00, 0x00, 0x01, 0x02, 0x02, 0x00, 0x00,
    0x05, 0x24, 0x00, 0x10, 0x01,
    0x05, 0x24, 0x01, 0x01, 0x01,
    0x04, 0x24, 0x02, 0x06,
    0x05, 0x24, 0x06, 0x00, 0x01,
    0x07, 0x05, 0x81, 0x03, 0x10, 0x00, 0x0A,
    0x09, 0x04, 0x01, 0x00, 0x02, 0x0A, 0x00, 0x00, 0x00,
    0x07, 0x05, 0x82, 0x02, 0x40, 0x00, 0x00,
    0x07, 0x05, 0x03, 0x02, 0x40, 0x00, 0x00,
])


def micro_motion_tree():
    config, interfaces = w.parse_configuration(MICRO_MOTION_CONFIG)
    return {
        "device": w.parse_device_descriptor(bytes([
            0x12, 0x01, 0x10, 0x01, 0x02, 0x00, 0x00, 0x40,
            0xA2, 0x15, 0x00, 0x04, 0x03, 0x00, 0x01, 0x02, 0x03, 0x01])),
        "config": config,
        "interfaces": interfaces,
        "strings": {"manufacturer": "MICRO MOTION INC. Boulder CO",
                    "product": "Micro Motion 5700 USB",
                    "serial_number": "00000000"},
        "speed": 2,
        "source": "windows_hub_ioctl",
    }


class ConfigurationParsingTests(unittest.TestCase):
    def test_parses_both_cdc_interfaces(self):
        config, interfaces = w.parse_configuration(MICRO_MOTION_CONFIG)
        self.assertEqual(config["bNumInterfaces"], 2)
        self.assertEqual(config["bmAttributes"], 0xC0)
        self.assertEqual(config["bMaxPower"], 50)  # 100 mA
        self.assertEqual(len(interfaces), 2)

    def test_communications_interface_has_interrupt_endpoint(self):
        _, interfaces = w.parse_configuration(MICRO_MOTION_CONFIG)
        comm = interfaces[0]
        self.assertEqual(comm["bInterfaceClass"], 2)
        self.assertEqual(comm["bInterfaceSubClass"], 2)  # Abstract (modem)
        self.assertEqual(comm["bNumEndpoints"], 1)
        self.assertEqual(len(comm["endpoints"]), 1)
        self.assertEqual(comm["endpoints"][0]["bEndpointAddress"], 0x81)
        self.assertEqual(comm["endpoints"][0]["bmAttributes"] & 3, 3)  # interrupt

    def test_data_interface_has_two_bulk_endpoints(self):
        _, interfaces = w.parse_configuration(MICRO_MOTION_CONFIG)
        data = interfaces[1]
        self.assertEqual(data["bInterfaceClass"], 0x0A)  # CDC Data
        self.assertEqual(data["bNumEndpoints"], 2)
        addrs = sorted(ep["bEndpointAddress"] for ep in data["endpoints"])
        self.assertEqual(addrs, [0x03, 0x82])
        for ep in data["endpoints"]:
            self.assertEqual(ep["bmAttributes"] & 3, 2)  # bulk
            self.assertEqual(ep["wMaxPacketSize"], 64)

    def test_cdc_functional_descriptors_recorded(self):
        _, interfaces = w.parse_configuration(MICRO_MOTION_CONFIG)
        names = [c["name"] for c in interfaces[0]["class_specific"]]
        self.assertIn("Header", names)
        self.assertIn("Abstract Control Management", names)
        self.assertIn("Union", names)

    def test_cdc_functional_values_match_lsusb(self):
        _, interfaces = w.parse_configuration(MICRO_MOTION_CONFIG)
        header, call, acm, union = interfaces[0]["class_specific"]
        self.assertEqual(header["bcdCDC"], "1.10")
        self.assertEqual((call["bmCapabilities"], call["bDataInterface"]), (1, 1))
        self.assertEqual(call["capabilities"], ["call management"])
        self.assertEqual(acm["bmCapabilities"], 6)
        self.assertEqual(acm["capabilities"], ["line coding and serial state", "sends break"])
        self.assertEqual((union["bMasterInterface"], union["bSlaveInterfaces"]), (0, [1]))

    def test_other_classes_are_not_given_cdc_names(self):
        item = w.parse_class_specific(bytes([5, 0x24, 1, 1, 1]), 0x0E)
        self.assertEqual(item["name"], "Subtype 0x01")
        self.assertNotIn("bmCapabilities", item)

    def test_short_functional_descriptors_are_reported_not_guessed(self):
        for subtype in (0, 1, 2, 6):
            with self.subTest(subtype=subtype):
                item = w.parse_class_specific(bytes([3, 0x24, subtype]), 2)
                self.assertEqual(item["error"], "descriptor too short")

    def test_endpoints_not_counted_as_interfaces(self):
        _, interfaces = w.parse_configuration(MICRO_MOTION_CONFIG)
        total_eps = sum(len(i["endpoints"]) for i in interfaces)
        self.assertEqual(total_eps, 3)

    def test_rejects_non_configuration_blob(self):
        self.assertEqual(w.parse_configuration(b"\x12\x01"), (None, []))

    def test_string_descriptor_decoded(self):
        payload = "Emerson".encode("utf-16-le")
        blob = bytes([len(payload) + 2, 0x03]) + payload
        self.assertEqual(w.parse_string_descriptor(blob), "Emerson")

    def test_device_descriptor_vid_pid(self):
        dev = micro_motion_tree()["device"]
        self.assertEqual(dev["idVendor"], 0x15A2)
        self.assertEqual(dev["idProduct"], 0x0400)


class MergeIntoSuiteTests(unittest.TestCase):
    def _base_info(self):
        # What read_descriptors builds from libusb on Windows before the hub
        # fallback: top-level device fields present, but interfaces/strings empty.
        return {
            "idVendor": "0x15a2", "idProduct": "0x400",
            "bDeviceClass": 2, "bDeviceSubClass": 0, "bDeviceProtocol": 0,
            "bcdUSB": "1.10", "bcdDevice": "0.03", "bMaxPacketSize0": 64,
            "speed": 2, "bNumConfigurations": 1,
            "string_indices": {"manufacturer": 1, "product": 2, "serial_number": 3},
            "strings": {}, "strings_available": False,
            "interfaces": [], "interfaces_available": False,
            "interfaces_error": "NotImplementedError",
        }

    def test_merge_fills_interfaces_and_strings(self):
        info = self._base_info()
        filled = hardware_helpers._apply_windows_tree(
            micro_motion_tree(), info, lambda *_: None)
        self.assertTrue(filled)
        self.assertTrue(info["interfaces_available"])
        self.assertTrue(info["strings_available"])
        self.assertEqual(len(info["interfaces"]), 2)
        self.assertEqual(info["strings"]["product"], "Micro Motion 5700 USB")

    def test_descriptor_checks_pass_after_merge(self):
        info = self._base_info()
        hardware_helpers._apply_windows_tree(
            micro_motion_tree(), info, lambda *_: None)
        device = {"vid": "15A2", "pid": "0400"}
        results = list(test_suite.descriptor_checks(info, device))
        # No check should be BLOCKED (None) once real descriptors are present.
        self.assertTrue(all(valid is not None for valid, _ in results))
        self.assertTrue(all(valid for valid, _ in results),
                        msg=[d for v, d in results if not v])

    def test_endpoint_checks_pass_after_merge(self):
        info = self._base_info()
        hardware_helpers._apply_windows_tree(
            micro_motion_tree(), info, lambda *_: None)
        results = list(test_suite.endpoint_checks(info))
        self.assertTrue(results)
        self.assertTrue(all(valid is not None for valid, _ in results))
        self.assertTrue(all(valid for valid, _ in results),
                        msg=[d for v, d in results if not v])

    def test_report_snapshot_is_decoded_without_changing_evidence(self):
        info = self._base_info()
        hardware_helpers._apply_windows_tree(micro_motion_tree(), info, lambda *_: None)
        before = deepcopy(info)
        text = report_generator.readable_text(report_generator.readable_snapshot(info))
        self.assertEqual(info, before)
        for expected in (
            "Full speed (12 Mbps)", "0xC0 (self-powered)", "100 mA", "67 bytes",
            "CDC Header: CDC version 1.10",
            "Capabilities 0x01 (call management); data interface 1",
            "Capabilities 0x06 (line coding and serial state, sends break)",
            "Master interface 0; slave interface 1",
            "Endpoint 0x81: Interrupt IN, 16 bytes, interval 10",
            "Endpoint 0x82: Bulk IN, 64 bytes", "Endpoint 0x03: Bulk OUT, 64 bytes",
        ):
            self.assertIn(expected, text)

    def test_merge_does_not_overwrite_existing_interfaces(self):
        info = self._base_info()
        info["interfaces_available"] = True
        info["interfaces"] = [{"existing": True}]
        info["config"] = {"kept": True}
        hardware_helpers._apply_windows_tree(
            micro_motion_tree(), info, lambda *_: None)
        self.assertEqual(info["config"], {"kept": True})
        self.assertEqual(info["interfaces"], [{"existing": True}])


if __name__ == "__main__":
    unittest.main()
