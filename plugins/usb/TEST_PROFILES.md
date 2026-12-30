# TEST_PROFILES.md

# USB Validation & Security Testing Console

## Test Profiles Reference Guide

This document describes all Validation Profiles and Security Profiles available within the USB Validation & Security Testing Console.

The objective of this document is to explain:

- What each profile does
- Why the profile exists
- What checks are performed
- How results should be interpreted
- What constitutes PASS or FAIL

---

# Validation Profiles

## Standard USB Validation

Start with V&V after scanning. Category switching remains optional; there is no prerequisite gate.
In hardware mode the suite checks EP0 size against negotiated speed, configuration count,
advertised identity strings, active configuration attribute bits and interface alternate settings.
Missing required evidence blocks these checks; a confirmed mismatch fails validation.
Raw bMaxPower is a declaration, not a measurement of actual current.
The suite compares VID/PID with OS identity, checks BCD digits, device class fields,
string length and embedded NULs, and decodes declared current using negotiated speed.
Endpoint Validation checks counts, address conflicts, reserved bits and packet sizes
for the active configuration, allowing address reuse across alternate settings.
CDC includes selected-port Windows driver observations, not a driver compatibility verdict.
These checks do not certify vendor requirements, fleet-wide serial uniqueness,
other operating systems, physical power draw or suspend/resume behavior.

This single selector entry groups exactly seven checks: Enumeration Validation,
Descriptor Validation, Descriptor Robustness Test, Endpoint Validation,
CDC Validation, HID Validation and Storage Validation. They are not
separate selector entries because they always run together.

### Generic Modbus RTU fallback

When a device has no profile commands of its own and the **Generic Modbus probe**
option is enabled, the serial security reviews (USB-11/15/17/18/19/20) fall back to
`generic_modbus_rtu.json`: read-only Modbus probes (Read Holding/Input Registers and
Report Slave ID) at the common address 1 and the Micro Motion service address 111.
A new Modbus RTU device therefore needs no per-device profile to get a read-only
attack-surface result. The fallback is **off by default** (device flag
`generic_probe_opt_in`, exposed as the "Generic Modbus probe" checkbox): with it off,
nothing is sent to an unprofiled device. The fallback never sends a write;
state-changing tests still require a device-specific profile and the active-write
opt-in.

### Add a Modbus read for a device (optional)

With **Generic Modbus probe** and Hardware mode enabled, CDC Validation tries the
Modbus reads in the device's own profile first, then the generic probes, and stops
at the first reply. No setup is needed. To read a specific register instead, add an
entry to `commands` in the profile (for example `micromotion_5700.json`):

```json
{
  "name": "Read <what the register holds>",
  "protocol": "modbus_rtu",
  "payload": "hex:6F 03 <register high> <register low> 00 02",
  "append_crc": true,
  "verify_crc": true,
  "read_only": true,
  "required": false
}
```

Give the request, not the reply, and leave out the CRC: it is calculated. Only
functions 03, 04 and 11 are sent by CDC Validation. Add `"expect": "hex:..."` only
for a value that is the same on every unit; a reply without it is a FAIL. The
serial security reviews also use profile commands.

The checks run sequentially and
produces a live results table plus one combined PDF/CSV report set (no JSON).
The checks run once. Automated profiles finish 10 seconds after the checks
complete, including when outcomes are FAIL, BLOCKED or SKIPPED. Reports are
saved during that period; slow report saving can extend it. STOP TEST can
cancel an active run or end the post-check wait early without changing completed
results. A single observation does not establish protocol/device-value
correctness or fix descriptor access restrictions. The results window can be
maximized and reopened using **View Results** during the current session.
PDF reports use labelled evidence bullets, a result overview and abbreviations;
raw diagnostic logs are separated from the main findings.
It is not an additional device protocol or a promise to run incompatible
profiles. Endpoint/interface checks require live descriptor evidence; CDC can
also use fresh exact-port Windows `usbser`/CDC-compatible-ID evidence. A COM
port alone does not establish CDC. Absent interfaces are skipped and unavailable evidence is blocked. Metadata-only
mode never substitutes simulation for real I/O.

Stress checks are separate selector entries requiring confirmation, not suite
options or result rows. Active security probes, reconnect, manual serial
console and packet analysis remain separate. All serial configuration and
manual communication use **Serial Console**; the duplicate suite serial
settings and HEX exchange controls have been removed. In hardware mode CDC
Validation opens the serial port and passively receives unsolicited data using
the matched profile's serial settings. It sends no commands. Opening the port
may change serial control lines; silence or inaccessible serial access is BLOCKED.
Received data does not prove command acceptance.

The Security Testing category lists 13 spreadsheet cases. USB-01, USB-05, USB-06,
USB-09, USB-10, USB-12, USB-13 and USB-14 were removed because their current
evidence overlaps standard validation; the distinct attacks they named have not
been tested. USB-25 can collect read-only live DFU interface evidence for a
selected USB or COM device with a unique matching USB serial number. It covers
only the active configuration and does not enter DFU mode. The assessment remains
BLOCKED because attack behavior and the expected security policy are not verified.
USB-08 sends up to 100 standard device GET_DESCRIPTOR requests with invalid
nonzero wIndex values from 1 through 100, with an 18-byte response limit and
one-second timeout per request. It requires Hardware mode, confirmation, a unique readable
USB serial number and a compatible libusb driver. The test stops on cancellation,
identity loss or a USB error other than a stall. Responses and backend-reported stalls
are logged; the host or driver may reject a request before it reaches the device.
the outcome remains BLOCKED because this limited probe cannot establish security or
comprehensive fuzzing coverage. It can disrupt the device, so use an authorized lab
device. USB-07 follows the same model with a bounded set of malformed descriptor
requests (invalid descriptor types, out-of-range indices and oversized lengths).
The remaining spreadsheet cases are now implemented in two honest families and are
distinct from the three named security reviews. The read-only descriptor-evidence
cases (USB-02, USB-03, USB-04, USB-22) collect live
descriptor evidence (bound interface classes, DFU interfaces, self-asserted identity, firmware release) and stay BLOCKED because the
attack itself is not verified and nothing is written to the device. The active
serial cases (USB-11, USB-15, USB-17, USB-18, USB-19, USB-20) open the
service port and report a valid unauthenticated reply as attack surface, not a
vulnerability; a state-changing command is withheld unless the caller opts in
(`active_write_opt_in`), and only a verified acknowledgement of an
unauthenticated state-changing command is a confirmed vulnerability that fails the
case. Serial cases and the CDC, HID and Storage reviews report BLOCKED, not PASS, when any
check was not run or could not be verified. A rejected write is not a vulnerability.
Select **USB devices** to discover non-COM devices; the active serial cases
still require COM selection. Driver restrictions or missing/ambiguous identity can
prevent collection.

See [One-click applicable device suite](README.md#one-click-applicable-device-suite)
for prerequisites, cancellation and outcome semantics. Descriptor Robustness
Test checks basic metadata/identifier validity, not exhaustive USB robustness.

Validation Profiles confirm that a USB device is correctly recognized, enumerated, and operational.

Validation profiles focus on:

- Device Presence
- USB Descriptors
- USB Class Information
- Enumeration State
- Connection Status

---

# 1. Descriptor Validation

## Purpose

Validates availability of essential USB descriptor information.

## Checks Performed

### Device Name

Verifies that a valid device name is present.

### Vendor ID (VID)

Verifies that a Vendor ID exists.

### Product ID (PID)

Verifies that a Product ID exists.

### USB Class

Verifies that a USB Class is reported.

### Connection State

Verifies that the device is connected.

## PASS Conditions

- All descriptor attributes are present.
- Device reports valid connection state.

## FAIL Conditions

- Missing Device Name
- Missing VID
- Missing PID
- Missing USB Class
- Device disconnected

## Example Output

```text
Device Name Present
VID Found
PID Found
USB Class Detected
Device Connected
```

---

# 2. Enumeration Validation

## Purpose

Verifies successful operating system enumeration.

## Checks Performed

### Device Presence

Validates that the operating system can detect the device.

### VID Availability

Validates Vendor ID availability.

### PID Availability

Validates Product ID availability.

### USB Class Availability

Validates class information availability.

### Connection State

Validates current connection state.

## PASS Conditions

Device successfully enumerated.

## FAIL Conditions

Enumeration incomplete.

## Example Output

```text
Device Found
VID Available
PID Available
USB Class Available
Connection Verified
```

---

# 3. CDC Validation

## Purpose

Checks CDC interface or correlated driver evidence and observes unsolicited
data from the selected device in hardware mode.

## Typical Devices

- Virtual COM Ports
- USB UART Bridges
- STM32 VCP Devices
- Serial Converters

## Checks Performed

### CDC Detection

Verifies CDC class identification.

### Passive serial reception

Reads unsolicited bytes from the selected COM port without sending a request.
The actual received bytes are included in the report.

## PASS Conditions

CDC is established and at least one unsolicited byte is received.

## FAIL Conditions

Unavailable CDC evidence, hardware access, or unsolicited bytes yields BLOCKED;
an absent matching interface is SKIPPED.

## Example Output

```text
Received bytes are recorded as hexadecimal in the check evidence.
```

---

# 4. HID Validation

## Purpose

Validates Human Interface Devices.

## Typical Devices

- USB Keyboard
- USB Mouse
- HID Controllers
- Input Devices

## Checks Performed

### HID Detection

Detects HID class devices.

### Keyboard Detection

Detects keyboard functionality.

### Mouse Detection

Detects mouse functionality.

### VID Verification

Verifies vendor identifier.

### PID Verification

Verifies product identifier.

### Connection Verification

Checks connection status.

## PASS Conditions

Valid HID interface detected.

## FAIL Conditions

Missing HID functionality.

---

# 5. Storage Validation

## Purpose

Validates USB storage devices.

## Typical Devices

- USB Flash Drives
- USB SSDs
- External Storage

## Checks Performed

### Storage Class Detection

Verifies storage functionality.

### VID Verification

Verifies vendor identifier.

### PID Verification

Verifies product identifier.

### Connection Verification

Checks active connection status.

## PASS Conditions

Storage device properly recognized.

## FAIL Conditions

Missing storage characteristics.

---

# 6. Reconnect Validation

## Purpose

Observes 51 operator-driven disconnect and reconnect events for a selected COM port.

## Checks Performed

Each cycle waits for the selected port to disappear and then return with matching
USB identity. Follow the prompts; each phase times out after 120 seconds.
Hardware mode and a verifiable serial number or hardware identity are required.

## PASS Conditions

All 51 disappearance/reappearance cycles complete with matching identity.

## FAIL Conditions

Identity changes or a phase times out. Cancellation yields CANCELLED.

---

# 7. Stability Validation

## Purpose

Observes the same 51 physical reconnect cycles as Reconnect Validation.
This is not continuous uptime monitoring, a full-load test, or a protocol test.

## Checks Performed

See Reconnect Validation for prerequisites, identity checks and timeouts.

## PASS Conditions

All 51 manual reconnect cycles complete.

## FAIL Conditions

Identity changes or a phase times out. Cancellation yields CANCELLED.

---

# 8. Endpoint Validation

## Purpose

Validates endpoint-related metadata.

## Checks Performed

### Device Validation

### VID Validation

### PID Validation

### USB Class Validation

### Connection Validation

## Current Status

Endpoint discovery currently uses simulated endpoint verification.

## Future Enhancement

- Endpoint Enumeration
- Endpoint Mapping
- Endpoint Security Analysis

---

# Security Profiles

Security Profiles evaluate exposure, risk, robustness and attack surface indicators.

Security Profiles do not identify vulnerabilities directly.

Security Profiles identify:

- Potential Attack Surfaces
- Exposure Levels
- Descriptor Quality
- Communication Risks
- Data Storage Risks

---

# 9. Descriptor Robustness Test

## Purpose

Evaluates descriptor completeness and quality.

## Checks Performed

### Device Name Quality

### VID Format Validation

### PID Format Validation

### USB Class Availability

### Connection Verification

## Generated Metrics

### Descriptor Score

```text
0% - 100%
```

### Risk Rating

```text
LOW
MEDIUM
HIGH
```

## Risk Interpretation

### LOW

Descriptors appear complete.

### MEDIUM

Descriptor information partially available.

### HIGH

Descriptors incomplete or suspicious.

---

# 10. Enumeration Stress Test

## Purpose

Evaluates repeated enumeration stability.

## Checks Performed

### Enumeration Cycle Monitoring

Repeated enumeration verification.

### Success Rate Evaluation

Enumeration success percentage calculation.

### Stability Assessment

Enumeration reliability evaluation.

## Generated Metrics

### Enumeration Success Rate

```text
100%
95%
80%
```

### Risk Rating

```text
LOW
MEDIUM
HIGH
```

## Example Output

```text
Enumeration Cycle 1/10 PASS
Enumeration Cycle 2/10 PASS
Enumeration Cycle 3/10 PASS

Success Rate : 100%
Risk Rating : LOW
```

---

# 11. CDC Security Review

## Purpose

Evaluates communication attack surface exposure.

## Security Focus

Communication devices provide pathways for external system interaction.

## Checks Performed

Checks whether a COM port is exposed and accessible. In Hardware mode, sends
the configured read-only probe, if one is defined for the selected device.
Unknown devices have no automatic command.

## Findings

For the Micro Motion 5700, a valid Modbus Report Slave ID reply is recorded as
an exposed capability, not a vulnerability. A matching Modbus exception is
reported as a response, not a successful identification read. Missing,
CRC-invalid, malformed or mismatched replies are inconclusive. The event log
includes the transmitted and received bytes for manual investigation.

The Serial Console is separate: disconnect the automated review before
connecting, then use device-documented commands and serial settings.

---

# 12. HID Attack Surface Review

## Purpose

Evaluates HID-related input attack surface.

## Security Focus

HID devices may generate operating system input events.

## Checks Performed

### HID Detection

### Keyboard Capability Detection

### Mouse Capability Detection

### Generic HID Detection

### Connection Verification

## Findings

### Keyboard Input Capability

Potential input generation capability.

### Mouse Input Capability

Potential cursor control capability.

### HID Interface Exposure

General HID presence.

## Risk Levels

### LOW

Minimal HID exposure.

### MEDIUM

Generic HID device.

### HIGH

Keyboard-style input capability detected.

---

# 13. Storage Exposure Review

## Purpose

Evaluates storage-based exposure risk.

## Security Focus

Storage devices may transfer information into or out of systems.

## Checks Performed

### Storage Detection

### Data Storage Capability

### Read Capability

### Write Capability

### Connection Verification

## Findings

### Removable Media Capability

Storage available.

### Read Access

Device may expose readable content.

### Write Access

Device may accept stored content.

### Data Exfiltration Surface

Potential file transfer capability.

## Risk Levels

### LOW

No storage capability detected.

### MEDIUM

Storage present with limited exposure.

### HIGH

Read and write capable removable storage device.

---

# Risk Rating Guide

## LOW

Minimal exposed attack surface.

Examples

```text
Webcam
Audio Adapter
Basic Peripheral
```

---

## MEDIUM

Moderate interaction capability.

Examples

```text
Generic HID
CDC Interface
Communication Devices
```

---

## HIGH

Significant interaction or storage capability.

Examples

```text
USB Keyboard
CDC Communication Interface
USB Storage Device
```

---

# Understanding PASS vs RISK

PASS does not mean Secure.

PASS means:

```text
The defined validation checks succeeded.
```

Risk Rating indicates:

```text
Potential attack surface exposure.
```

Examples

```text
PASS + LOW RISK

Expected device behavior with minimal exposure.
```

```text
PASS + HIGH RISK

Device operates correctly but exposes significant attack surface.
```

```text
FAIL + HIGH RISK

Device behavior requires investigation.
```

---

# Future Security Profiles

Planned Security Enhancements

- Device Trust Assessment
- USB Identity Analysis
- HID Injection Readiness Assessment
- CDC Traffic Review
- Endpoint Analysis
- Endpoint Security Review
- Descriptor Anomaly Detection
- USB Compliance Assessment
- Endpoint Fuzz Readiness Assessment
- Device Reputation Scoring

---
# Author

Kishor Rankhamb

Engineer II Product Security

USB Validation & Security Testing Console
Development Project

---

# Version

Current Version: v1.0