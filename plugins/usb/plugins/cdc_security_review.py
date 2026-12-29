from plugins.base import TestPlugin

from core import device_profile as _profiles
from core import hardware_helpers as _hw
from core.findings import (
    Finding,
    FindingReport,
    CONFIRMED,
    INCONCLUSIVE,
    NOT_AFFECTED,
    ATTACK_SURFACE,
    INFO,
    LOW,
    MEDIUM,
    HIGH,
)


def classify_write_result(command, sent_ok, result):
    """
    Return (outcome, reason) for a state-changing probe.

    ``accepted`` needs a validated positive acknowledgement and ``rejected`` an
    explicit refusal. Silence, invalid replies, echoes and unrecognised bytes
    prove neither, so they are ``unverified``.
    """
    if not sent_ok:
        return "unverified", result.get("error", "no verified reply")
    exception = result.get("modbus_exception")
    if exception in (0x01, 0x02, 0x03):
        return "rejected", f"Modbus exception 0x{exception:02X}"
    if exception is not None:
        return "unverified", f"Modbus exception 0x{exception:02X} does not show whether the write was applied"
    if command.get("protocol") == "modbus_rtu" and result.get("crc_ok") is True:
        return "accepted", "valid Modbus reply to the write request"
    if result.get("expect_matched"):
        return "accepted", "documented acknowledgement received"
    return "unverified", "reply is not a recognised acknowledgement"


class CDCSecurityReview(TestPlugin):

    _probe_logger = None
    """
    Active serial-exposure review.

    Instead of inferring risk from metadata, this review opens the serial
    control channel and actively tests what the device does with real bytes.

    It distinguishes two very different things:

    * **Attack surface (not a vulnerability).** A valid response to a safe,
      read-only identification probe indicates that the channel is reachable.
      An exception response is reported separately and is not a successful
      read. Neither response alone establishes a vulnerability.

    * **Confirmed vulnerability.** The device acts on an unauthenticated
      *state-changing* command (a write / configuration / control request).
      That crosses a security boundary: any host that can open the port can
      change the device's state without authentication. Reported as a
      CONFIRMED VULNERABILITY; fails the review.

    State-changing probes are **never** sent by default. A command must be
    explicitly marked ``state_changing`` in a device profile *and* the caller
    must opt in (``device['active_write_opt_in'] == True``) before any such
    byte is written, so the tool cannot alter a transmitter's state on its own.
    """

    name = "CDC Security Review"

    def execute(self, device, logger, use_hardware=False):

        logger("[INFO] Starting CDC Security Review")
        logger("--------------------------------")
        logger("[INFO] Device Information")
        logger(f"Device Name : {device.get('name', 'Unknown')}")
        logger(f"VID         : {device.get('vid', 'N/A')}")
        logger(f"PID         : {device.get('pid', 'N/A')}")
        logger(f"Port        : {device.get('port', 'N/A')}")
        logger("--------------------------------")

        report = FindingReport(logger)

        port = device.get("port", "N/A")

        # --- Context (what the device exposes, stated as fact, not risk) ----
        if device.get("usb_class") == "CDC" or port not in (None, "N/A"):
            report.add(Finding(
                title="Serial control channel is exposed to the host",
                severity=INFO,
                status=CONFIRMED,
                evidence=[f"COM port assigned: {port}"],
            ))
        else:
            report.add(Finding(
                title="No serial control channel exposed",
                severity=INFO,
                status=NOT_AFFECTED,
            ))
            return report.result()

        if port in (None, "N/A"):
            report.add(Finding(
                title="Command acceptance could not be tested",
                severity=MEDIUM,
                status=INCONCLUSIVE,
                impact="No COM port is assigned, so no data could be sent.",
            ))
            return report.result()

        # --- Active probe -------------------------------------------------
        if not use_hardware:
            report.add(Finding(
                title="Unauthenticated command acceptance not actively tested",
                severity=MEDIUM,
                status=INCONCLUSIVE,
                impact=(
                    "Hardware mode is disabled, so no data was sent to the "
                    "device. Enable hardware mode to actively verify whether "
                    "the device accepts unauthenticated commands."
                ),
            ))
            return report.result()

        self._active_probe(device, port, report, logger)
        return report.result()

    def _classify_commands(self, profile, allow_fallback=False):
        """
        Split profile commands into read-only and state-changing lists.

        A command is treated as state-changing if it is explicitly marked
        ``state_changing`` or ``write``. Everything else is considered
        read-only and safe to send. Only read-only commands are ever sent
        unless the caller explicitly opts in to active-write testing.
        """
        read_only = []
        state_changing = []
        for command in _profiles.resolve_commands(profile, self._probe_logger, allow_fallback):
            if command.get("state_changing") or command.get("write") \
                    or command.get("read_only") is False:
                state_changing.append(command)
            else:
                read_only.append(command)
        return read_only, state_changing

    def _send(self, port, command, settings, logger):
        """Send one profile command; return (sent_ok, result_dict)."""
        return _hw.serial_transaction(
            port,
            command.get("payload", ""),
            logger,
            baudrate=settings.get("baudrate", 115200),
            timeout=command.get("timeout", settings.get("timeout", 2)),
            read_size=settings.get("read_size", 256),
            settle=settings.get("settle", 0.2),
            expect=command.get("expect"),
            append_crc=command.get("append_crc", False),
            append_newline=command.get("append_newline", False),
            verify_crc=command.get("verify_crc", False),
            protocol=command.get("protocol"),
            **_profiles.line_settings(settings),
        )

    def _active_probe(self, device, port, report, logger):

        self._probe_logger = logger
        self._generic_opt_in = bool(device.get("generic_probe_opt_in"))
        profile = _profiles.find_profile(device, logger=logger)
        settings = _profiles.serial_settings(profile)

        # First, can the channel even be opened without credentials?
        ok, info = _hw.cdc_check(
            port,
            logger,
            baudrate=settings.get("baudrate", 115200),
            timeout=settings.get("timeout", 2),
            **_profiles.line_settings(settings),
        )

        if not ok:
            report.add(Finding(
                title="Serial control channel could not be opened",
                severity=INFO,
                status=INCONCLUSIVE,
                evidence=[str(info)],
                impact="The port exists but could not be opened for testing "
                       "(it may be in use by another application).",
            ))
            return

        read_only, state_changing = self._classify_commands(profile, self._generic_opt_in)

        if not read_only and not state_changing:
            report.add(Finding(
                title="Command acceptance not verified",
                severity=INFO,
                status=INCONCLUSIVE,
                evidence=[
                    f"Port {port} opened with no credentials",
                    "No known-safe protocol probe is defined for this device",
                ],
                impact=(
                    "The channel opened without authentication, but no safe "
                    "command is known for this device, so command handling "
                    "was not actively tested. Add a read-only probe to a "
                    "device profile to confirm."
                ),
                remediation="Define a read-only command in a device profile "
                            "to actively test command handling.",
            ))
            return

        self._probe_read_only(read_only, port, settings, report, logger)
        self._probe_state_changing(
            device, state_changing, port, settings, report, logger
        )

    def _probe_read_only(self, commands, port, settings, report, logger):
        """Send read-only probes and report only what each response proves."""

        if not commands:
            return

        failures = []
        pending_exception = None

        for command in commands:
            label = command.get("name", "probe")
            logger(f"[INFO] Active probe : sending read-only '{label}'")

            try:
                sent_ok, result = self._send(port, command, settings, logger)
            except Exception as ex:
                failures.append(f"{label}: error: {ex}")
                logger(f"[WARN] Read-only probe '{label}' failed: {ex}")
                continue

            evidence = [
                f"Probe: {label} (read-only)",
                f"TX: {result.get('request', '')}",
                f"RX: {result.get('response', '')}"
                f" ({result.get('response_len', 0)} bytes)",
            ]
            if not sent_ok or not result.get("response_len"):
                failures.extend(evidence + [
                    f"Result: {result.get('error', 'no_response')}",
                ])
                continue

            if command.get("protocol") == "modbus_rtu":
                outcome, description = self._classify_modbus_response(result)
                if outcome == "invalid":
                    failures.extend(evidence + [f"Result: {description}"])
                    logger(f"[WARN] Read-only probe '{label}': {description}")
                    continue
                if outcome == "exception":
                    # Remember the first exception, but keep probing: another
                    # read-only probe may still return data (attack surface).
                    if pending_exception is None:
                        pending_exception = (description, evidence)
                    logger(f"[INFO] Read-only probe '{label}': Modbus exception {description}")
                    continue

                report.add(Finding(
                    title="Service port returned a valid Modbus identification "
                          "response",
                    severity=LOW,
                    status=CONFIRMED,
                    category=ATTACK_SURFACE,
                    evidence=evidence + [
                        "The probe did not perform an authentication step.",
                    ],
                    impact=(
                        "A valid identification response is an exposed "
                        "capability, not proof of a vulnerability or "
                        "acceptance of state-changing commands."
                    ),
                    remediation="If the service port should not be openly "
                                "reachable, require authentication or restrict "
                                "which hosts may open it.",
                ))
            else:
                report.add(Finding(
                    title="Serial data received after a read-only probe",
                    severity=INFO,
                    status=INCONCLUSIVE,
                    evidence=evidence,
                    impact=(
                        "The response was not interpreted as a specific "
                        "protocol reply; command acceptance is not verified."
                    ),
                ))
            return

        if pending_exception is not None:
            description, evidence = pending_exception
            report.add(Finding(
                title=f"Service port returned a Modbus exception: {description}",
                severity=INFO,
                status=INCONCLUSIVE,
                evidence=evidence,
                impact=(
                    "A matching, CRC-valid exception response was "
                    "received; no successful identification response "
                    "was returned. This does not establish a vulnerability."
                ),
            ))
            return

        if failures:
            report.add(Finding(
                title="Read-only probe result could not be verified",
                severity=LOW,
                status=INCONCLUSIVE,
                evidence=failures,
                impact=(
                    "No valid, matching response was verified. The device may "
                    "be idle, use different framing, or return an invalid reply."
                ),
            ))

    @staticmethod
    def _classify_modbus_response(result):
        """Interpret the configured Modbus RTU Report Slave ID probe."""
        read_functions = {0x03, 0x04, 0x11}
        try:
            request = bytes.fromhex(result.get("request", ""))
            response = bytes.fromhex(result.get("response", ""))
        except ValueError:
            return "invalid", "Invalid request or response bytes"
        if result.get("crc_ok") is not True:
            return "invalid", "Response CRC was not verified"
        if len(request) < 4 or request[1] not in read_functions:
            return "invalid", "Unsupported Modbus probe"
        function = request[1]
        if len(response) < 3 or response[0] != request[0]:
            return "invalid", "Invalid response length or device address"
        if response[1] == (function | 0x80):
            if len(response) != 5:
                return "invalid", "Invalid Modbus exception length"
            code = response[2]
            if code == 0x01:
                return "exception", "0x01 Illegal Function; the requested function was rejected"
            return "exception", f"code 0x{code:02X}"
        if response[1] != function:
            return "invalid", "Response function does not match the probe"
        if response[2] < 2 or len(response) != response[2] + 5:
            return "invalid", "Invalid Modbus read byte count"
        if function == 0x11:
            return "identification", "Valid identification response"
        return "identification", f"Valid data response (function 0x{function:02X})"

    def _probe_state_changing(
        self, device, commands, port, settings, report, logger
    ):
        """
        Actively test whether an unauthenticated *state-changing* command is
        accepted. This is the only path that can confirm a real vulnerability,
        and it is gated behind an explicit opt-in so nothing is written by
        default.
        """

        if not commands:
            return

        opt_in = bool(device.get("active_write_opt_in"))

        if not opt_in:
            report.add(Finding(
                title="Unauthenticated state-changing command acceptance not "
                      "tested (active-write opt-in required)",
                severity=MEDIUM,
                status=INCONCLUSIVE,
                evidence=[
                    f"{len(commands)} state-changing probe(s) are defined for "
                    "this device but were not sent.",
                    "Set active_write_opt_in to authorise writing to the "
                    "device before this boundary test runs.",
                ],
                impact=(
                    "Whether the device acts on unauthenticated "
                    "state-changing commands - the real security boundary - "
                    "was deliberately not tested, because doing so would write "
                    "to the device."
                ),
            ))
            return

        for command in commands:
            label = command.get("name", "state-changing probe")
            logger(
                f"[WARN] Active WRITE probe (opt-in) : sending "
                f"state-changing '{label}'"
            )

            try:
                sent_ok, result = self._send(port, command, settings, logger)
            except Exception as ex:
                report.add(Finding(
                    title="State-changing probe could not be completed",
                    severity=MEDIUM,
                    status=INCONCLUSIVE,
                    evidence=[f"Probe: {label}", f"error: {ex}"],
                ))
                continue

            outcome, reason = classify_write_result(command, sent_ok, result)

            if outcome == "accepted":
                report.add(Finding(
                    title="Device acts on unauthenticated state-changing "
                          "commands",
                    severity=HIGH,
                    status=CONFIRMED,
                    evidence=[
                        f"Probe: {label} (state-changing)",
                        f"TX: {result.get('request', '')}",
                        f"RX: {result.get('response', '')}"
                        f" ({result.get('response_len', 0)} bytes)",
                        "The device acknowledged a state-changing request "
                        "with no authentication step.",
                    ],
                    impact=(
                        "Security boundary crossed: any host that can open "
                        "this COM port can change the device's state without "
                        "authentication."
                    ),
                    remediation="Require authentication before accepting "
                                "state-changing commands on the service port.",
                ))
            else:
                rejected = outcome == "rejected"
                report.add(Finding(
                    title="Device rejected the state-changing probe" if rejected
                          else "State-changing probe result could not be verified",
                    severity=INFO if rejected else MEDIUM,
                    status=NOT_AFFECTED if rejected else INCONCLUSIVE,
                    evidence=[
                        f"Probe: {label}",
                        f"TX: {result.get('request', '')}",
                        f"RX: {result.get('response', '')}",
                        f"Result: {reason}",
                    ],
                ))
