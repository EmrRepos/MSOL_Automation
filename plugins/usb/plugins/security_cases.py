"""
Active, opt-in-gated serial security cases.

Each class below is an active security review that opens the device's serial
control channel and reports what the device actually does with real bytes,
using the evidence-based model in :mod:`core.findings`. They follow the same
firm rules as :class:`plugins.cdc_security_review.CDCSecurityReview`:

* Nothing is sent unless Hardware mode is enabled and a COM port is assigned;
  otherwise the case is INCONCLUSIVE (deliberately not tested), never a finding.
* Read-only probes may be sent to establish exposed attack surface. A
  *state-changing* command is withheld unless the caller explicitly opts in
  (``device['active_write_opt_in'] is True``), so the tool cannot alter or
  damage a device on its own.
* A confirmed capability is ATTACK_SURFACE, not a vulnerability. Only a device
  acting on an unauthenticated state-changing command (or returning secret
  material it should not) is a CONFIRMED VULNERABILITY that fails the review.
  Anything that cannot be proven is INCONCLUSIVE, and a case with an
  inconclusive check and no confirmed vulnerability is BLOCKED, never PASS.

The device-specific protocol knowledge (which bytes are safe to send) lives in
device profiles, exactly as for the existing reviews, so no case fabricates or
sends arbitrary bytes to an unprofiled device.
"""

from plugins.base import TestPlugin
from plugins.cdc_security_review import CDCSecurityReview, classify_write_result

from core import device_profile as _profiles
from core import hardware_helpers as _hw
from core.findings import (
    Finding,
    FindingReport,
    CONFIRMED,
    INCONCLUSIVE,
    NOT_AFFECTED,
    ATTACK_SURFACE,
    VULNERABILITY,
    INFO,
    LOW,
    MEDIUM,
    HIGH,
)


def _classify_commands(profile, logger=None, allow_fallback=False):
    """Split profile commands into read-only and state-changing lists."""
    read_only = []
    state_changing = []
    for command in _profiles.resolve_commands(profile, logger, allow_fallback):
        if command.get("state_changing") or command.get("write") \
                or command.get("read_only") is False:
            state_changing.append(command)
        else:
            read_only.append(command)
    return read_only, state_changing


def _send(port, command, settings, logger):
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


class CommandChannelCase(TestPlugin):
    """
    Base class for the active serial security cases.

    Subclasses set the finding wording and which command classes they probe.
    """

    name = "Unnamed security case"

    probe_read_only = True
    probe_state_changing = True

    # Read-only probe (attack surface) wording.
    surface_severity = LOW
    surface_category = ATTACK_SURFACE
    surface_title = "Service port is reachable by an unauthenticated host"
    surface_impact = (
        "Attack surface: the device returns a valid, CRC-checked reply to an unauthenticated request. "
        "This is an exposed capability, not proof that state-changing commands are accepted."
    )
    surface_remediation = (
        "If the service port should not be openly reachable, require authentication or restrict which "
        "hosts may open it."
    )

    # State-changing probe (confirmed vulnerability) wording.
    state_title = "Device acts on an unauthenticated state-changing command"
    state_impact = (
        "Security boundary crossed: any host that can open this COM port can change the device's state "
        "without authentication."
    )
    state_remediation = (
        "Require authentication before accepting state-changing commands on the service port."
    )

    def read_only_commands(self, read_only):
        """Which read-only profile commands this case should send (default: all)."""
        return read_only

    def state_changing_commands(self, state_changing):
        """Which state-changing profile commands this case should send (default: all)."""
        return state_changing

    def execute(self, device, logger, use_hardware=False):
        logger(f"[INFO] Starting {self.name}")
        logger("--------------------------------")
        logger("[INFO] Device Information")
        logger(f"Device Name : {device.get('name', 'Unknown')}")
        logger(f"VID         : {device.get('vid', 'N/A')}")
        logger(f"PID         : {device.get('pid', 'N/A')}")
        logger(f"Port        : {device.get('port', 'N/A')}")
        logger("--------------------------------")

        report = FindingReport(logger)
        port = device.get("port", "N/A")

        if port in (None, "N/A"):
            report.add(Finding(
                title=f"{self.name}: not tested",
                severity=MEDIUM,
                status=INCONCLUSIVE,
                impact="No COM port is assigned, so the serial control channel could not be reached.",
            ))
            return report.result()

        if not use_hardware:
            report.add(Finding(
                title=f"{self.name}: not actively tested",
                severity=MEDIUM,
                status=INCONCLUSIVE,
                impact=(
                    "Hardware mode is disabled, so no data was sent to the device. Enable hardware mode to "
                    "actively verify this case."
                ),
            ))
            return report.result()

        self._probe(device, port, report, logger)
        return report.result()

    def _probe(self, device, port, report, logger):
        profile = _profiles.find_profile(device, logger=logger)
        settings = _profiles.serial_settings(profile)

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
                impact="The port exists but could not be opened for testing (it may be in use by "
                       "another application).",
            ))
            return

        read_only, state_changing = _classify_commands(
            profile, logger, bool(device.get("generic_probe_opt_in")))
        selected_ro = self.read_only_commands(read_only) if self.probe_read_only else []
        selected_sc = self.state_changing_commands(state_changing) if self.probe_state_changing else []

        if not selected_ro and not selected_sc:
            report.add(Finding(
                title=f"{self.name}: no suitable command is defined for this device",
                severity=INFO,
                status=INCONCLUSIVE,
                evidence=[
                    f"Port {port} opened with no credentials",
                    "No profile command relevant to this security case is defined; nothing was sent.",
                ],
                impact=(
                    "The channel opened without authentication, but no command relevant to this case is "
                    "known for this device, so the behaviour was not actively tested."
                ),
                remediation="Add a relevant command to a device profile to actively test this case.",
            ))
            return

        if self.probe_read_only:
            self._probe_read_only(selected_ro, port, settings, report, logger)
        if self.probe_state_changing:
            self._probe_state_changing(device, selected_sc, port, settings, report, logger)

    def _probe_read_only(self, commands, port, settings, report, logger):
        if not commands:
            return

        failures = []
        pending_exception = None
        for command in commands:
            label = command.get("name", "probe")
            logger(f"[INFO] {self.name}: sending read-only '{label}'")

            try:
                sent_ok, result = _send(port, command, settings, logger)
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
                failures.extend(evidence + [f"Result: {result.get('error', 'no_response')}"])
                continue

            if command.get("protocol") == "modbus_rtu":
                outcome, description = CDCSecurityReview._classify_modbus_response(result)
                if outcome == "invalid":
                    failures.extend(evidence + [f"Result: {description}"])
                    logger(f"[WARN] Read-only probe '{label}': {description}")
                    continue
                if outcome == "exception":
                    # Remember the first exception, but keep probing: another
                    # read-only probe may still return data (attack surface).
                    if pending_exception is None:
                        pending_exception = (description, evidence)
                    logger(f"[INFO] {self.name}: '{label}' Modbus exception {description}")
                    continue
                self._add_surface(report, evidence)
                return

            report.add(Finding(
                title="Serial data received after a read-only probe",
                severity=INFO,
                status=INCONCLUSIVE,
                evidence=evidence,
                impact=(
                    "The response was not interpreted as a specific protocol reply; command acceptance "
                    "for this case is not verified."
                ),
            ))
            return

        if pending_exception is not None:
            description, evidence = pending_exception
            report.add(Finding(
                title=f"Service port responded with a Modbus exception: {description}",
                severity=INFO,
                status=INCONCLUSIVE,
                evidence=evidence,
                impact=(
                    "A matching, CRC-valid exception response was received; no successful data "
                    "read was returned. This does not establish a vulnerability."
                ),
            ))
            return

        if failures:
            report.add(Finding(
                title=f"{self.name}: read-only probe result could not be verified",
                severity=LOW,
                status=INCONCLUSIVE,
                evidence=failures,
                impact=(
                    "No valid, matching response was verified. The device may be idle, use different "
                    "framing, or return an invalid reply."
                ),
            ))

    def _add_surface(self, report, evidence):
        report.add(Finding(
            title=self.surface_title,
            severity=self.surface_severity,
            status=CONFIRMED,
            category=self.surface_category,
            evidence=evidence + ["The probe did not perform an authentication step."],
            impact=self.surface_impact,
            remediation=self.surface_remediation,
        ))

    def _probe_state_changing(self, device, commands, port, settings, report, logger):
        if not commands:
            report.add(Finding(
                title=f"{self.name}: state-changing acceptance not tested",
                severity=INFO,
                status=INCONCLUSIVE,
                evidence=["No state-changing command is defined for this device; no write was sent."],
            ))
            return

        if not bool(device.get("active_write_opt_in")):
            report.add(Finding(
                title=f"{self.name}: unauthenticated state-changing acceptance not tested "
                      "(active-write opt-in required)",
                severity=MEDIUM,
                status=INCONCLUSIVE,
                evidence=[
                    f"{len(commands)} state-changing probe(s) are defined for this device but were not sent.",
                    "Set active_write_opt_in to authorise writing to the device before this boundary test runs.",
                ],
                impact=(
                    "Whether the device acts on unauthenticated state-changing commands - the real security "
                    "boundary - was deliberately not tested, because doing so would write to the device."
                ),
            ))
            return

        for command in commands:
            label = command.get("name", "state-changing probe")
            logger(f"[WARN] Active WRITE probe (opt-in) : sending state-changing '{label}'")

            try:
                sent_ok, result = _send(port, command, settings, logger)
            except Exception as ex:
                report.add(Finding(
                    title=f"{self.name}: state-changing probe could not be completed",
                    severity=MEDIUM,
                    status=INCONCLUSIVE,
                    evidence=[f"Probe: {label}", f"error: {ex}"],
                ))
                continue

            outcome, reason = classify_write_result(command, sent_ok, result)
            if outcome == "accepted":
                report.add(Finding(
                    title=self.state_title,
                    severity=HIGH,
                    status=CONFIRMED,
                    category=VULNERABILITY,
                    evidence=[
                        f"Probe: {label} (state-changing)",
                        f"TX: {result.get('request', '')}",
                        f"RX: {result.get('response', '')}"
                        f" ({result.get('response_len', 0)} bytes)",
                        "The device acknowledged a state-changing request with no authentication step.",
                    ],
                    impact=self.state_impact,
                    remediation=self.state_remediation,
                ))
            else:
                rejected = outcome == "rejected"
                report.add(Finding(
                    title=f"{self.name}: device rejected the state-changing probe" if rejected
                          else f"{self.name}: state-changing probe result could not be verified",
                    severity=INFO if rejected else MEDIUM,
                    status=NOT_AFFECTED if rejected else INCONCLUSIVE,
                    evidence=[
                        f"Probe: {label}",
                        f"TX: {result.get('request', '')}",
                        f"RX: {result.get('response', '')}",
                        f"Result: {reason}",
                    ],
                ))


class UnauthorizedDeviceAccess(CommandChannelCase):
    name = "USB-11 - Unauthorized USB Device Access"
    probe_state_changing = False
    surface_title = "Unauthenticated host can open the service port and receive a response"
    surface_impact = (
        "Attack surface: any host that can open this COM port receives a valid, CRC-checked reply with no "
        "authentication step. This is an exposed capability, not proof that state-changing commands are accepted."
    )


class UnauthorizedConfigurationChanges(CommandChannelCase):
    name = "USB-15 - Unauthorized USB Configuration Changes"
    probe_read_only = False
    state_title = "Unauthorized configuration change confirmed: device applied a state-changing command without authentication"
    state_impact = (
        "Security boundary crossed: any host that can open this COM port can change the device's "
        "configuration without authentication."
    )


class AuthenticationBypass(CommandChannelCase):
    name = "USB-17 - Authentication Bypass via USB Commands"
    surface_title = "Device answers commands with no authentication step"
    surface_impact = (
        "Attack surface: the device returns a valid reply to an unauthenticated request. Whether a "
        "state-changing command is also accepted is the real boundary and is only tested when active-write "
        "opt-in is set."
    )
    state_title = "Authentication bypass confirmed: device acts on an unauthenticated state-changing command"


class ConfigurationExtraction(CommandChannelCase):
    name = "USB-18 - USB-Based Configuration Extraction"
    probe_state_changing = False
    surface_title = "Device returns identification/configuration data to an unauthenticated host"
    surface_impact = (
        "Attack surface: configuration or identity data is readable over the service port with no "
        "authentication. The sensitivity of the exposed data governs the real impact."
    )


class CryptographicKeyExtraction(CommandChannelCase):
    name = "USB-19 - Cryptographic Key Extraction via USB"
    probe_state_changing = False
    surface_severity = HIGH
    surface_category = VULNERABILITY
    surface_title = "Device returned cryptographic key material to an unauthenticated host"
    surface_impact = (
        "A command that returns cryptographic key material responded without authentication: secret material "
        "is readable by any host that can open the port."
    )
    surface_remediation = "Never expose key material over the service port; require authentication and avoid read-back of secrets."

    def read_only_commands(self, read_only):
        return [
            command for command in read_only
            if command.get("sensitive") or command.get("key_material")
            or "key" in str(command.get("name", "")).lower()
        ]


class SecurityControlBypass(CommandChannelCase):
    name = "USB-20 - Security Control Bypass via USB"
    surface_title = "Device answers the service port with no authentication step"
    surface_impact = (
        "Attack surface: the control channel responds without authentication; whether a protected control "
        "can be toggled is tested only under active-write opt-in."
    )
    state_title = "Security control bypass confirmed: device acted on an unauthenticated state-changing command"
    state_impact = (
        "Security boundary crossed: a protected control responded to an unauthenticated state-changing "
        "command from any host that can open the port."
    )
