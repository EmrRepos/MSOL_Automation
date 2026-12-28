from plugins.base import TestPlugin
from core import device_profile
from core import hardware_helpers


class CDCValidationTest(TestPlugin):
    name = "CDC Validation"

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
            logger("[WARN] No unsolicited CDC bytes received during the observation window.")
            details.append("No unsolicited bytes received during the observation window.")
            return {"status": "BLOCKED", "passed": 0, "total": 1, "details": details}
        evidence = f"Received {len(data)} bytes from {port}: {data.hex(' ')}"
        logger(f"[INFO] {evidence}")
        details.append(evidence)
        details.append("Unsolicited bytes do not establish command acceptance or protocol correctness.")
        return {"status": "PASS", "passed": 1, "total": 1, "details": details}
