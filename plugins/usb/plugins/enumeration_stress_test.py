from plugins.base import TestPlugin


class EnumerationStressTest(TestPlugin):

    name = "Enumeration Stress Test"

    def execute(self, device, logger, use_hardware=False):

        logger(
            "[INFO] Starting Enumeration Stress Test"
        )

        logger(
            "--------------------------------"
        )

        logger(
            f"Device Name : {device.get('name', 'Unknown')}"
        )

        logger(
            f"VID         : {device.get('vid', 'N/A')}"
        )

        logger(
            f"PID         : {device.get('pid', 'N/A')}"
        )

        logger(
            "--------------------------------"
        )

        from core.hardware_helpers import read_descriptors

        checks = []
        details = []

        iterations = 10

        if not use_hardware or any(device.get(key) in (None, "", "N/A") for key in ("vid", "pid")):
            reason = (
                "Hardware mode is required; no descriptor reads were performed."
                if not use_hardware else
                "USB VID and PID are required; no descriptor reads were performed."
            )
            logger(f"[BLOCKED] {reason}")
            return {"status": "BLOCKED", "passed": 0, "total": iterations, "details": [reason]}

        for i in range(
            1,
            iterations + 1
        ):

            try:
                ok, _ = read_descriptors(device["vid"], device["pid"], logger)
            except Exception as ex:
                logger(f"[WARN] Enumeration stress hardware error: {ex}")
                ok = False
            logger(f"[{'PASS' if ok else 'FAIL'}] Enumeration Cycle {i}/{iterations} (pyusb)")
            checks.append(ok)

        passed = sum(checks)

        total = len(checks)

        logger(
            "--------------------------------"
        )

        logger(
            f"[INFO] Successful Enumerations : "
            f"{passed}/{total}"
        )

        success_rate = round(
            (passed / total) * 100,
            2
        )

        logger(
            f"[INFO] Success Rate : "
            f"{success_rate}%"
        )

        #
        # Security Assessment
        #

        if success_rate == 100:

            risk = "LOW"

        elif success_rate >= 80:

            risk = "MEDIUM"

        else:

            risk = "HIGH"

        logger(
            f"[INFO] Risk Rating : {risk}"
        )

        details.append(
            f"Enumeration Success Rate = "
            f"{success_rate}%"
        )

        details.append(
            f"Security Risk Rating = "
            f"{risk}"
        )

        return {

            "status":
                "PASS"
                if passed == total
                else "FAIL",

            "passed": passed,

            "total": total,

            "details": details
        }