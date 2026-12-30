# USB Validation & Security Testing Console

## 1. Overview

A Windows desktop application for discovering USB serial/COM devices, running
validation and security reviews, communicating over serial, analyzing USB captures,
and exporting evidence for development teams.

Device selection uses the connected device's identity, not a fixed VID/PID list.
Use only on authorized devices and protect captures and reports containing
sensitive information.

On startup and when COM devices are discovered, the application creates a
command-free profile for each USB VID/PID pair that has no existing exact
profile. Generated profiles contain the observed name and manufacturer but no
serial number, protocol commands or verified serial settings. They do not prove
the device model or security. A missing or invalid VID/PID prevents creation
and is reported in the event log; discovery continues. Devices that do not
expose a COM port are not discovered by this workflow.

Profiles are grouped by VID/PID, not physical device. Different products can
share a USB bridge and VID/PID, so review any existing matching profile before
running its device-specific commands; a VID/PID match alone does not establish
model identity. Existing profiles are never overwritten, and a matching
manually configured profile takes precedence over an automatically generated
profile.

## 2. Prerequisites

- **Windows x64** with **Python 3.14 x64** installed; this is the CI-tested environment.
- A USB serial/COM device and its manufacturer-approved Windows driver for live testing.
- Internet access for the initial Python dependency installation.
- **For new USB captures:** use Wireshark with USBPcap; follow its installation
  and permission requirements. This application does not record USB traffic.
- **Firmware updates:** use the manufacturer's approved updater, firmware and maintenance procedure.

Offline capture analysis does not require administrator rights, connected hardware,
or USBPcap to be running.

## 3. Initial Setup

Download or clone this repository, then open PowerShell in the repository root.

### Create the shared environment and install dependencies

```powershell
py -3.14 setup_environment.py
```

### Start the application

```powershell
.\.venv\Scripts\python.exe launcher.py usb
```

These commands use the virtual environment directly; activation and PowerShell
execution-policy changes are not required. Automated reports are saved in
`reports/usb` under the repository root, regardless of where the application was
launched from. Source-run history and device
profiles are stored under this plugin's directory.
Generated profiles are stored in `plugins\usb\device_profiles` for source runs
and `%LOCALAPPDATA%\USB_Pentest_Framework\device_profiles` for packaged runs.
Packaged runs load both bundled profiles and these persistent profiles.
For Windows executable builds and their different data location, see the
[repository release instructions](../../README.md#build-windows-executables).

## 4. Project Architecture and Hardware Mode

The UI selects devices and workflows, the runner coordinates plugins and
hardware access, and the reporting/history components save results. Shared Python
modules live in the `core` package. The standalone entry point remains
`main.py`; the repository-level launcher provides another way to start it.

```text
USB_Pentest_Framework/
|-- main.py                         # Application entry point
|-- TEST_PROFILES.md                # Detailed profile reference
|-- core/
|   |-- __init__.py
|   |-- theme.py                    # Application styling
|   |-- com_port_manager.py         # COM discovery and metadata
|   |-- device_manager.py           # Device management
|   |-- usb_class_mapper.py         # USB class labels
|   |-- test_runner.py              # Execution, cancellation and reporting
|   |-- test_suite.py               # Standard suite and revalidation
|   |-- hardware_helpers.py         # USB/serial hardware operations
|   |-- device_profile.py           # Device-specific serial profiles
|   |-- serial_evidence.py          # Serial response evidence
|   |-- findings.py                 # Security finding representation
|   |-- packet_analysis.py          # Offline USB packet analysis
|   |-- report_generator.py         # PDF/CSV exports
|   |-- report_paths.py             # Default report directory
|   `-- database.py                 # SQLite history storage
|-- ui/
|   |-- main_window.py              # Main application and workflow guards
|   |-- header.py
|   |-- top_toolbar.py
|   |-- dashboard_panel.py
|   |-- com_port_panel.py
|   |-- device_details_panel.py
|   |-- test_panel.py
|   |-- suite_results_panel.py
|   |-- status_item.py              # Outcome colors for table cells
|   |-- packet_analysis_dialog.py
|   |-- report_center.py
|   `-- log_panel.py
|-- plugins/
|   |-- base.py
|   |-- enumeration_test.py
|   |-- descriptor_test.py
|   |-- descriptor_robustness_test.py
|   |-- endpoint_test.py
|   |-- cdc_test.py
|   |-- hid_test.py
|   |-- storage_test.py
|   |-- enumeration_stress_test.py
|   |-- cdc_security_review.py
|   |-- hid_attack_surface_review.py
|   |-- storage_exposure_review.py
|   |-- reconnect_test.py
|   |-- stability_test.py
|   |-- serial_comm_test.py
|   `-- serial_console.py
|-- device_profiles/                # JSON serial-protocol configuration (incl. generic Modbus fallback)
|-- tests/                          # Unit and headless GUI tests
|-- reports/usb/                    # Default PDF/CSV reports, in the repository root
|-- usb_tests.db                    # Local SQLite test history
```

### What is Hardware mode?

- **On:** allows the selected profile to access real USB/serial hardware, subject to driver permissions.
- **Off:** uses metadata-only behavior; the standard suite does not perform device I/O and hardware-dependent results remain BLOCKED.
- **Serial Console:** connects manually with its own settings; it does not require Hardware mode.
- **Packet analysis:** an offline workflow; Hardware mode does not start it.

Do not replace a production device's driver just to obtain a passing descriptor
result. Unavailable evidence is not a hardware pass.

### Descriptor recovery on Windows (CDC/serial devices)

Windows binds CDC-ACM devices (such as the Micro Motion 5700) to the native
`usbser` driver that provides the COM port. That driver blocks the libusb
control transfers used to read interface, endpoint and string descriptors, so
those checks would otherwise stay BLOCKED. In Hardware mode the suite falls back
to the **USB hub driver**, which returns the cached descriptor tree through
read-only `GET_DESCRIPTOR` IOCTLs -- the same technique USBView/UsbTreeView use.
This recovers the full configuration, interface, endpoint and string descriptors
and the CDC functional descriptors (Header, Call Management, ACM, Union) **without
unbinding the driver or opening the COM port**. Descriptor and Endpoint checks can
then be evaluated, and HID/Storage are SKIPPED when no such interface exists. CDC
Validation listens for serial data, so it remains BLOCKED for a device that sends
nothing until it is asked, unless **Generic Modbus probe** is enabled. With that
option, a silent port is sent read-only Modbus requests (the device profile's own
reads first, see [TEST_PROFILES.md](TEST_PROFILES.md)): a valid reply (including a
Modbus exception) is a PASS, an invalid reply is a FAIL, and no reply is BLOCKED. See
[core/win_usb_descriptors.py](core/win_usb_descriptors.py).

## 5. Key Features and Coverage

| Feature | Scope and coverage |
|---|---|
| COM discovery | Detects COM ports and displays available device identity and USB metadata. |
| Standard USB Validation | Runs seven grouped validations once and finishes automatically after a 10-second post-check period. |
| Enumeration Validation | Validates available enumeration and selected-device identity evidence. |
| Descriptor Validation | Validates available USB descriptor fields and identity evidence. |
| Descriptor Robustness | Evaluates basic metadata/identifier consistency, not exhaustive fuzzing. |
| Endpoint Validation | Evaluates available endpoint descriptors. |
| CDC Validation | Evaluates CDC descriptors or correlated Windows driver evidence for the selected COM port. |
| HID Validation | Evaluates HID interface evidence when accessible. |
| Storage Validation | Evaluates mass-storage interface evidence when accessible. |
| Enumeration Stress Test | Performs repeated descriptor reads as a separately confirmed workflow. Blocked unless Hardware mode is on. |
| CDC Security Review | Reviews serial exposure and may send a configured read-only profile probe in Hardware mode. |
| HID Attack Surface Review | Reviews HID interface exposure; does not inject keystrokes. |
| Storage Exposure Review | Reviews mass-storage interface exposure; does not establish access to sensitive files. |
| Reconnect Validation | Runs the separate reconnect-observation workflow. |
| Stability Validation | Performs repeated observations; not long-duration stability certification. |
| Serial Console | Sends user-supplied ASCII/HEX and observes responses using configurable serial settings. |
| Packet Security Analysis | Reviews Wireshark USBPcap captures for credential-like text, readable data, transfer issues and repeated payloads. |
| Live Results and Event Log | Displays evidence, outcomes, durations, timestamped boundaries and check separators. |
| Dashboard | Summarizes detected COM ports and session run counts: started, passed, failed and other outcomes. |
| Reporting and History | Saves PDF/CSV evidence reports and automated test summaries in SQLite. |

The CDC Security Review distinguishes a valid Modbus identification reply
from an exception (such as Illegal Function). An exception confirms a reply,
not a successful read; invalid or missing replies are inconclusive. The
read-only probe does not establish that state-changing commands are accepted. For manual
experiments, disconnect the automated test and use the Serial Console with
device-documented commands and framing.

The seven standard validations run only as part of **Standard USB Validation** and
are listed below the test case selector. When **START TEST** is unavailable, the
reason is shown below it. USB-08 sends up to 100 malformed
standard GET_DESCRIPTOR requests to the selected authorized device after explicit
confirmation. It can disrupt a device; a compatible USB driver and unique, readable
USB serial number are required. The report records real responses and stalls, not
a security pass or comprehensive fuzzing coverage. USB-07 sends a bounded set of
malformed USB descriptor requests under the same confirmation and requirements.
The read-only descriptor-evidence cases (USB-02, USB-03, USB-04, USB-22 and
USB-25) collect live descriptor evidence but keep a BLOCKED
assessment, because the attack behavior and expected policy are not verified. The
active serial cases (USB-11, USB-15, USB-17, USB-18, USB-19 and USB-20)
open the service port and report a valid unauthenticated reply as attack surface,
never as a vulnerability; a state-changing command is sent only when the caller
opts in (`active_write_opt_in`), and only a verified acknowledgement of such a command is a
confirmed vulnerability. Serial cases and the CDC, HID and Storage reviews report BLOCKED, not PASS, when any
check was not run or could not be verified. A rejected write is not a vulnerability.
Security entries whose current evidence overlapped
standard validation have been removed; the distinct attacks they named have not
been tested. See [TEST_PROFILES.md](TEST_PROFILES.md) for limitations and device
requirements.

## 6. How to Run

### Standard validation

1. Connect the authorized device and start the application using the setup command.
2. Select its COM port and confirm the displayed identity.
3. Disconnect the Serial Console and other applications using that port.
4. Choose **Standard USB Validation** and enable **Hardware mode** for live access.
5. Click **START TEST** and review the live results in the **Standard USB Validation** tab.
6. Switch to **Live Event Log** for the log, and wait for automatic completion and report saving.
7. Click **VIEW REPORTS** to open Report Center and view saved PDF/CSV reports.

On smaller windows, scroll the left sidebar to reach all test controls.
**STOP TEST** is available only during a run or while the Serial Console is connected.
The selected port remains selected when another port is detected; if it is
disconnected, check the newly displayed selection before starting another run.
The results tab opens automatically when the standard suite starts. **View Results**
returns to the current or most recent suite results; other profiles show their
detailed output in the event log.
The dashboard counts overall runs in the current session, not individual checks.
Blocked, skipped, cancelled, error and unknown outcomes appear under **Other outcomes**,
not as passed or failed runs.

Automated profiles finish automatically 10 seconds after their checks complete,
whether results pass, fail, are blocked or are skipped. Report saving runs during
that period and may extend it if slow. **STOP TEST** can still request cancellation;
native driver calls may take time to return. Stopping during the post-check wait
preserves completed results. The standard suite does not repeat the checks.

### Other workflows

- **Separate profiles:** select the required stress, security, reconnect or stability profile, then click START TEST; review any confirmation first.
- **Serial Console:** select it, click START TEST, configure device-specific framing, then Connect; a missing reply does not prove rejection.
- **Packet analysis:** use Wireshark with USBPcap to capture authorized traffic,
  stop recording, and save it as a USBPcap `.pcap` or `.pcapng` file.
  Open **USB PACKET ANALYSIS**, browse to the completed file, then click
  **Analyze and Save PDF/CSV**; select an observation row for packet evidence.

USBPcap captures may include traffic from every device on the selected hub,
including sensitive data; isolate the target where possible and protect the file.
Stop local tests and disconnect the Serial Console before a firmware update.
The application does not control Wireshark or the vendor updater: **STOP TEST**
does not stop either of them. Use the manufacturer's approved update procedure.

### Interpreting results

- **PASS / FAIL:** the stated requirement succeeded or failed.
- **BLOCKED / SKIPPED:** evidence/access is unavailable, or an interface is verified as not applicable.
- **ERROR / CANCELLED:** an operation failed, or the run was stopped.

Interface exposure and pattern matches are not automatically confirmed
vulnerabilities. Standard USB validation does not establish HART/protocol
acceptance, firmware-signature enforcement or update success.

### Packet-analysis boundaries

Both classic USBPcap PCAP and PCAPNG (link type 249) are supported, including
Wireshark exports, both byte orders and microsecond/nanosecond timestamps.
PCAPNG support reads Enhanced, obsolete and Simple Packet Blocks and honours each
interface's declared timestamp resolution; multi-section files and non-USBPcap
link types are rejected explicitly. Large declared snapshot limits are accepted;
actual captured packets are limited to 1 MiB each.

Analysis is local and read-only, labels observations by bus/address without
claiming target identity, and omits raw payloads and credential values from
reports. Evidence includes frame numbers, timestamps, offsets and SHA-256 hashes.
There is no decryption or cross-packet reassembly; capture issues and analysis
limits are disclosed. No matches is **not a security pass**, and generic packet
analysis cannot guarantee detection of every vulnerability.

## 7. Supported Report Formats

- **PDF:** summaries, outcome meanings, review actions, device details and
  evidence. The suite overview uses green for PASS, red for FAIL, orange for
  BLOCKED and blue-grey for SKIPPED alongside text labels. The first page leads with the overall
  result, then the reason and next step for each check that needs action; detailed evidence, logs
  and definitions follow. Each page shows the run ID and page number.
- **CSV:** tabular results with labelled evidence for further review.
- **JSON reports are not generated.** Device-profile JSON remains configuration.

Automated validation saves each PDF/CSV pair in `reports/usb` under the
repository root (or the application data folder for the packaged executable),
using the local date:

```text
USB_Report_YYYY-MM-DD.pdf
USB_Report_YYYY-MM-DD.csv
```

Additional reports on the same day get a numbered suffix such as `_2`; existing
reports are not replaced. Packet analysis suggests the same naming format but
allows another destination and confirms replacement of existing PDF/CSV reports.
Older reports are not moved.
Report Center lists PDFs first and CSVs second, newest first within each group,
and refreshes while open. It shows the result, test and device recorded in each
report's CSV (`-` when that CSV is missing), and can search and filter the list.
Select a report to open it or permanently delete that
individual file after confirmation; deleting one format does not delete its pair.
Reports saved elsewhere can be opened from their chosen location.
Export errors are explicitly logged.

## 8. Test History

For source runs, automated test summaries are stored in `plugins/usb/usb_tests.db`,
regardless of the working directory. The packaged executable uses
`%LOCALAPPDATA%\USB_Pentest_Framework\usb_tests.db`. Existing root databases
are not moved or merged automatically. History includes timestamp, device name,
profile and result. Standard validation adds one suite summary; detailed
evidence remains in its reports.

Manual Serial Console sessions and offline packet analysis do not create
automated test-history entries. Keep the database and required reports when
archiving results.

### Serial profile settings

A device profile's `serial` section accepts `baudrate`, `timeout`, `read_size`, `settle`,
`bytesize` (5-8), `parity` (`N`, `E`, `O`, `M`, `S`) and `stopbits` (1, 1.5, 2). Framing defaults
to 8-N-1. A command with `"protocol": "modbus_rtu"` passes only when the reply has the
requested slave address and function code (or its exception), a consistent length and a valid
CRC. An echo of the request alone is a failure.

## Development and CI

Run the software tests without connected hardware:

```powershell
$env:QT_QPA_PLATFORM = "offscreen"
Push-Location plugins\usb
..\..\.venv\Scripts\python.exe -B -m unittest discover -s tests -p "test_*.py" -v
Pop-Location
```

No CI workflow is configured in this repository; run the tests locally before merging.
They use mocks, synthetic captures and serial loopback, and do not certify physical
devices, flash firmware, build executables or deploy the application.
The entry point disables bytecode-cache writes; use `-B` for other Python runs.

## Author

Kishor Rankhamb

Engineer II Product Security

USB Validation & Security Testing Console Development Project

## Version

Choose **Help > About** in the application to see the version embedded in
your build. Release versions are maintained in
[`framework/release_info.py`](../../framework/release_info.py).
