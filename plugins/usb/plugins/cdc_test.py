from plugins.base import TestPlugin
from core import device_profile
from core import hardware_helpers


# Modbus functions that only read. Checked on the bytes themselves, because the
# probe file can be replaced by a user copy.
READ_FUNCTIONS = {0x03, 0x04, 0x11}
EXCEPTION_NAMES = {
    0x01: "illegal function", 0x02: "illegal data address", 0x03: "illegal data value",
    0x04: "device failure", 0x05: "acknowledge", 0x06: "device busy",
}


def _is_modbus(command):
    return command.get("protocol") == "modbus_rtu"


def _request_bytes(payload):
    """Return the full request; a CRC already present in the frame is kept, not repeated."""
    data = hardware_helpers.build_payload(payload)
    if len(data) >= 4 and hardware_helpers.modbus_crc(data[:-2]) == int.from_bytes(data[-2:], "little"):
        return data
    return hardware_helpers.build_payload(data, append_crc=True)


def modbus_read_probes(logger, profile=None):
    """Return (name, request, expect) reads: the device's own, then the generic ones."""
    own = [command for command in device_profile.commands(profile) if _is_modbus(command)]
    probes = _read_only(own, logger)
    known = {request for _, request, _ in probes}
    generic = _read_only(device_profile.fallback_commands(logger), logger)
    return probes + [probe for probe in generic if probe[1] not in known]


def _read_only(commands, logger):
    """Keep only the commands whose request bytes are really Modbus reads."""
    probes = []
    for command in commands:
        try:
            request = _request_bytes(command.get("payload"))
        except (TypeError, ValueError):
            request = b""
        # Address 0 is broadcast: every device would act on it and none may answer.
        if len(request) >= 4 and request[0] != 0 and request[1] in READ_FUNCTIONS:
            probes.append((command.get("name", "Modbus read"), request, command.get("expect")))
        else:
            logger(f"[WARN] Skipped probe that is not a Modbus read: {command.get('name')}")
    return probes


def _reply_value(info):
    """Describe the data bytes of a valid read reply."""
    request, response = bytes.fromhex(info["request"]), bytes.fromhex(info["response"])
    reply, _, _ = hardware_helpers.check_modbus_reply(request, response)
    data = reply[3:-2]
    text = data.decode("ascii", "ignore")
    readable = f" (text {text!r})" if data and len(text) == len(data) and text.isprintable() else ""
    return f"Data returned: {data.hex(' ') or 'none'}{readable}"


class CDCValidationTest(TestPlugin):
    name = "CDC Validation"

    @staticmethod
    def _modbus_read(port, settings, logger, profile=None):
        """Send read requests until the device replies; return a check outcome."""
        details = ["Generic Modbus probe enabled: read-only Modbus requests were sent to the device."]

        def outcome(status):
            return {
                "status": status, "passed": int(status == "PASS"), "total": 1, "details": details,
                "evidence": "passive serial observation + Modbus read request/reply",
            }

        probes = modbus_read_probes(logger, profile)
        if not probes:
            details[0] = "Generic Modbus probe enabled, but no read-only probe is available; nothing was sent."
            return outcome("BLOCKED")
        for name, request, expect in probes:
            logger(f"[INFO] Modbus read: {name}")
            ok, info = hardware_helpers.serial_transaction(
                port, request, logger, baudrate=settings["baudrate"], timeout=settings["timeout"],
                read_size=settings["read_size"], settle=settings["settle"],
                expect=expect, protocol="modbus_rtu", **device_profile.line_settings(settings),
            )
            error = info.get("error")
            if info.get("request"):
                details.append(f"{name}: sent {info['request']}; received {info.get('response') or 'nothing'}")
            if ok:
                code = info.get("modbus_exception")
                if code is None:
                    details.append("Valid Modbus data reply: address, function, length and CRC match.")
                    details.append(_reply_value(info))
                    if info.get("expect_matched"):
                        details.append(f"Expected value found: {expect}")
                else:
                    details.append(
                        f"Valid Modbus exception 0x{code:02X} ({EXCEPTION_NAMES.get(code, 'other')}): "
                        "the device answered correctly but did not return the requested data."
                    )
                details.append(
                    "This verifies two-way Modbus communication only, not measurement values or security."
                )
                return outcome("PASS")
            if error in ("no_response", "only_request_echo_received"):
                continue
            if error == "expectation_not_met":
                details.append(f"The device answered, but the expected value was not found: {expect}")
                return outcome("FAIL")
            if str(error).startswith("bad_expect"):
                details.append(f"The profile's expected value is invalid: {error}")
                return outcome("BLOCKED")
            if info.get("response"):
                details.append(f"The reply is not a valid Modbus answer to this request: {error}")
                return outcome("FAIL")
            details.append(f"Modbus read could not be completed: {error}")
            return outcome("BLOCKED")
        details.append(
            "No Modbus reply. The address, serial settings or protocol may differ; this does not prove a fault."
        )
        return outcome("BLOCKED")

    def execute(self, device, logger, use_hardware=False):
        logger("[INFO] Starting receive-only CDC validation.")
        details = ["Receive-only observation; no data was transmitted to the device."]
        if not use_hardware:
            details.append("Hardware mode is disabled; no device data was received.")
            return {"status": "BLOCKED", "passed": 0, "total": 1, "details": details}
        port = device.get("port")
        if not port or port == "N/A":
            details.append("No COM port is available for passive reception.")
            return {"status": "BLOCKED", "passed": 0, "total": 1, "details": details}
        profile = device_profile.find_profile(device, logger=logger)
        settings = device_profile.serial_settings(profile)
        data, error = hardware_helpers.serial_receive(
            port, settings["baudrate"], settings["timeout"], settings["read_size"],
            **device_profile.line_settings(settings),
        )
        if error:
            logger(f"[WARN] Passive CDC reception unavailable: {error}")
            details.append(f"Passive reception unavailable: {error}")
            return {"status": "BLOCKED", "passed": 0, "total": 1, "details": details}
        if not data:
            if device.get("generic_probe_opt_in"):
                logger("[INFO] No unsolicited CDC bytes received; trying read-only Modbus requests.")
                return self._modbus_read(port, settings, logger, profile)
            logger("[WARN] No unsolicited CDC bytes received during the observation window.")
            details.append("No unsolicited bytes received during the observation window.")
            return {"status": "BLOCKED", "passed": 0, "total": 1, "details": details}
        evidence = f"Received {len(data)} bytes from {port}: {data.hex(' ')}"
        logger(f"[INFO] {evidence}")
        details.append(evidence)
        details.append("Unsolicited bytes do not establish command acceptance or protocol correctness.")
        return {"status": "PASS", "passed": 1, "total": 1, "details": details}
