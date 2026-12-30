# Ethernet/IP Security Pentest Framework

Python desktop workbench for authorized EtherNet/IP assessments in ICS/OT environments.
It implements bounded live EtherNet/IP/CIP baseline tests, identity discovery, an
attack-surface review catalog and developer-oriented packet evidence reports. It can
connect to an explicitly authorized real device, but has only been verified against
offline simulated responses here. It is not an exhaustive vulnerability scanner or
a complete implementation of the CIP specifications.

## Run

The standalone EtherNet/IP implementation uses Python 3.10+ and the standard
library with Tkinter. For the shared Windows environment used by both plugins,
follow the [repository setup](../../README.md#setup) using Python 3.14 x64.
Install dependencies from the repository root with
`python -m pip install -r requirements.txt`. ReportLab is required for PDF export.
Windows python.org installations normally include Tk; on Linux,
install your distribution's Tkinter package if needed.

```powershell
.\.venv\Scripts\python.exe launcher.py ethernetip
```

Run this command from the repository root. The standalone `python main.py`
command and CLI examples below are run from `plugins\ethernetip`; the root
launcher also forwards these CLI arguments, for example
`.\.venv\Scripts\python.exe launcher.py ethernetip coverage`.

The native desktop window opens directly; there is no web server or browser URL.
Enter one authorized IPv4 target and operator/scope reference, and confirm authorization.
**Check TCP 44818** performs a separately confirmed connection check without application
data. A timeout is inconclusive, including on a direct Ethernet connection.

The read-only baseline is preselected. Use the checkboxes, **Select baseline**, or
**Clear selection**, then click **Run**. Fuzz cases require separate approval; live
write-denial checks are a separate action under **More tools**. CIP and fuzz cases
perform session registration and cleanup as needed. Progress shows selected operations
finished, not a security verdict. Device applicability is not detected automatically.

The GUI saves numbered PDFs automatically in `reports\ethernetip` beside the repository
or executable. Use **Open current report** to view the latest report, or
**Report Center** to search, filter, open and delete saved reports and evidence files.
Deleting removes only the selected file. Reports from earlier versions show `-` as their
result. Recorded exchanges
are saved in a matching sensitive `.evidence.json` file. Select **Include packet evidence
in report** for a hex/ASCII appendix, or enable it after the run and use **More tools >
Save current report again**. CLI reports are saved only with `--output` as PDF or JSON.
Optional read-access rules, supplied with the CLI `--profile` option, compare existing
evidence with an approved target-bound policy; they are not needed to run tests.

Use **More tools > Attack-surface reviews** to record supported operator decisions.
Save unsaved notes before replacing an assessment. Existing evidence cannot be relabeled
with another target; the application saves pending evidence before replacement.
Each selected run replaces the previous in-memory assessment. Reports identify selected
cases and required session setup and cleanup.
Fuzz cases require a separate fuzzing confirmation. If the selection mixes baseline and
fuzz cases, the baseline runs first and fuzzing runs in a separate session after at least
one second. Cancellation, baseline failure, unexpected baseline replies, or failed baseline
cleanup prevents the fuzz phase from starting. Mixed runs use at most two sessions and 42 requests in total (43 with `ENIP-06`); each
phase retains its own pacing and work budget.

### Bounded fuzz tests

Fuzzing is separate from the read-only baseline. Select the desired `FUZ-01` through
`FUZ-08` rows, click **Run**, and accept the additional warning only when fuzzing that
specific target is approved. The report saves automatically.

`FUZ-01` to `FUZ-04` run in one session and probe class, instance and attribute boundaries and a mismatched CIP
path length using GetAttributeSingle. Their responses are observations, not automatic
pass/fail or vulnerability verdicts; boundary values may be valid for a particular device.
`FUZ-05` to `FUZ-08` must be selected explicitly. They send an invalid command, nonzero
options, an unregistered session handle and an incomplete payload. Each uses its own
connection, after any session has been closed. A device may correctly ignore these requests
or close the connection.

After a timeout or disconnect, the suite waits one second and sends one ListIdentity on a new
connection. No reply marks the case `device_unresponsive`, adds a developer review candidate
and stops the run. If the device answers, a silent `FUZ-05` to `FUZ-08` case is `observed` and
the run continues; a silent `FUZ-01` to `FUZ-04` case is `inconclusive` and the run stops. A crash, reboot, filtering or link loss can look
the same. **Stop** skips this check. It is not continuous monitoring: an operator must still
monitor device and process health.
This is not exhaustive fuzzing or protocol conformance testing.

For CLI use, from the repository root, replace the example IP with the authorized target:

```powershell
.\.venv\Scripts\python.exe .\plugins\ethernetip\main.py fuzz 192.0.2.10 --authorized --fuzz-authorized --operator "Name / approved ticket" --output "fuzz.pdf"
```

The example IP is a documentation address, not a real device. Omitting either
authorization flag blocks the fuzz command.

## Safety Boundaries

- Obtain written authorization, approved network vantage points, a maintenance window,
	an operations contact, backups and a recovery/stop plan before sending traffic.
- Read-only does not mean risk-free. Fragile controllers and protocol stacks can be
	affected even by valid requests. Prefer a representative isolated lab first.
- The CLI `discover` command sends just one ListIdentity request. The baseline opens
	one TCP connection to `44818`, sends at most 12 requests and registers at most one
	session. Selecting `ENIP-06` adds one unicast UDP request. The seven allowed CIP reads target Identity class `0x01`, instance `1`,
	attributes `1-7`, using GetAttributeSingle (`0x0E`). No arbitrary service executor exists.
- Live-suite request starts are spaced by at least 250 ms, with a work budget of at least
	30 seconds, extended for long timeouts so a slow device can finish and be cleaned up,
	no automatic retries and response payloads capped at 16 KiB. Individual connection or
	exchange deadlines default to 3 seconds and are configurable from 0.2-5 seconds via CLI.
	A cleanup-send attempt may extend the work budget by up to one pacing interval and
	one configured timeout, excluding OS scheduling overhead.
- **Stop** cancels subsequent test requests, not an already-blocking socket operation.
	After the current request finishes or times out, cleanup is attempted if the stream
	remains usable. A broken stream is closed without additional protocol requests.
	Force-closing the application can interrupt cleanup; stop and await completion first.
- There is no broadcast, subnet scan, automatic retry or background network polling.
- The opt-in fuzz suite sends up to 30 total requests including session setup, cleanup
	and device checks, with at least one second between requests, a work budget of at least
	60 seconds that grows with the timeout and selected cases, and no retries.
	It sends four cases by default and up to eight when selected. `FUZ-01` to `FUZ-04` stop on a
	timeout, transport failure, encapsulation rejection or malformed response. Cleanup may take an additional pacing
	interval and request timeout. A completed run does not establish device health.
- A separately approved isolated-bench write-denial suite can send the original values
	of Identity attributes 1-3 back to the device. Even same-value writes can have side
	effects. Arbitrary/process writes, resets, mode changes, implicit I/O, ForwardOpen,
	flooding, credential attacks and broader fuzzing are not implemented.
- Authorization is an operator attestation, not a technical authorization enforcement
	system. Network controls and organizational approvals remain essential.

## Attack Surface

Potential impact labels describe what a failed control could affect. They are not
measured severity ratings or confirmed findings. All review areas begin **Not assessed**.
Identity discovery, a single session lifecycle, Identity-only CIP reads, same-value write
denial and fixed malformed requests have live checks. CIP Security has an offline evidence
review. Other assessment areas remain manual or explicitly unimplemented.

| ID | Area | Current assessment method |
| --- | --- | --- |
| EIP-01 | Identity disclosure / TCP 44818 | Single-target ListIdentity probe |
| EIP-02 | Discovery / UDP 44818 | Optional unicast UDP ListIdentity (`ENIP-06`); broadcast-domain review is manual |
| EIP-03 | Session lifecycle and resource limits | One registration/cleanup lifecycle; limits remain manual |
| EIP-04 | Explicit CIP reads, objects and tags | Live Identity attributes 1-7; other objects remain uncovered |
| EIP-05 | Writes, resets and controller mode changes | Isolated-bench same-value write-denial checks on Identity attributes 1-3; otherwise manual |
| EIP-06 | CIP Security, trust and legacy paths | Offline configuration and certificate evidence (`--cip-security-evidence`); no handshake |
| EIP-07 | Implicit I/O / UDP 2222 | Peer, multicast and approved capture review |
| EIP-08 | Connection ownership / ForwardOpen | Ownership and connection policy review |
| EIP-09 | Routed CIP / backplane / bridges | Architecture and conduit review |
| EIP-10 | Encapsulation, CPF and CIP parser robustness | Bounded `FUZ-01` to `FUZ-08` cases on isolated hardware; vendor evidence review |
| EIP-11 | Firmware and published advisories | Exact product/build advisory matching |
| EIP-12 | Adjacent web, SNMP and engineering interfaces | Approved inventory and management review |
| EIP-13 | Segmentation and remote access | Firewall, zone and conduit review |
| EIP-14 | Detection, backups and recovery | Operations evidence and restoration review |

The catalog contains exposure, verification and mitigation guidance for each area.
Vendor-specific objects, device capabilities and deployed architecture require additional
review. This list is a starting point, not exhaustive or a conformance checklist.

A successful ListIdentity response is an **informational observation**, not proof of a
vulnerability, unrestricted CIP access or absent CIP Security. The reported revision is
not sufficient to establish firmware CVE applicability. Timeouts, rejected requests and
empty identity lists are inconclusive, not a clean bill of health. The returned identity
address is device-reported metadata and may differ from the actual scoped TCP endpoint.
Device metadata is unauthenticated and should be corroborated with approved inventory.

## CLI

Print the assessment catalog offline:

```powershell
python main.py assess
```

Print implemented live cases and explicit coverage gaps offline:

```powershell
python main.py coverage
```

The coverage output also traces all 46 cases from the Gen5 baseline workbook to
implemented read-only or partial fuzz coverage, profile-dependent checks, manual review,
or explicit exclusions. The two Identity-related enumeration cases are only partially covered:
the live suite reads Identity attributes 1-7 and does not establish whether that
exposure is authorized. Only the eight listed fuzz cases, `FUZ-01` to `FUZ-08`, are executable;
arbitrary writes, flooding, and other excluded cases are not enabled by appearing in the catalog.

Authorized single-target request, using a documentation address as a placeholder:

```powershell
python main.py discover 192.0.2.10 --authorized --operator "Tester / approved ticket OT-123" --timeout 3 --output assessment.pdf
```

Run the bounded baseline after obtaining approval for the specific device:

```powershell
python main.py test 192.0.2.10 --authorized --operator "Tester / approved lab ticket OT-123" --timeout 3 --output device-baseline.pdf
```

To run selected cases instead, repeat the `--case` option, for example
`--case CIP-03 --case CIP-04` with `test`, or `--case FUZ-01 --case FUZ-02` with
`fuzz`. To mix baseline and fuzz cases, use the `selected` command with repeated
`--case` options and both `--authorized` and `--fuzz-authorized`. Reports include the
selection in JSON reproduction arguments. Replace these examples with the cases and target
approved for your assessment.

Run the same-value Identity write-denial checks only on an isolated bench with no connected
process or outputs. This sends writes to the device and needs all three attestations:

```powershell
python main.py write-test 192.0.2.10 --authorized --write-authorized --isolated-lab --operator "Tester / approved lab ticket OT-123" --output write-denial.pdf
```

Optional and offline command-line features, which are not available in the desktop window:

- `--profile policy.json` (with `test` or `selected`) compares the results with an approved
  read-access policy for the same target.
- `--cip-security-evidence evidence.json` adds an operator-supplied CIP Security configuration
  and certificate review to the report. No handshake is performed. `secure_transports` may be
  empty only when `mode` is `disabled` or `unknown`.
- `simulate-write` produces a synthetic write example. It contacts no device and its output is
  not device evidence.

Replace the placeholder only with an explicitly approved target. There are no live
network tests in the test suite. Discovery failures return exit code `1` and an
inconclusive report when the supplied scope is valid; missing required authorization
arguments return exit code `2`. An empty identity response returns `0` for a completed
exchange but remains inconclusive. The `assess` command does not contact a target.

The `test` and `fuzz` commands return `1` for an incomplete/cancelled suite or setup/export error
and `0` when the suite traversal completes. Exit code `0` does not mean all tests ran,
all controls passed, or no vulnerabilities exist. Inspect each case's status and any
skipped dependencies. Authorization arguments are mandatory for active commands.

## Live Baseline Cases

| Case | Request and observation |
| --- | --- |
| ENIP-01 | ListIdentity (`0x0063`): item lengths and identity metadata |
| ENIP-02 | ListServices (`0x0004`): item framing, version, capabilities and name |
| ENIP-03 | ListInterfaces (`0x0064`): count and item framing; unsupported is not a finding |
| ENIP-04 | RegisterSession (`0x0065`): version/options response and nonzero handle |
| CIP-01 | GetAttributeSingle: Identity vendor ID (`UINT`) |
| CIP-02 | Identity device type (`UINT`) |
| CIP-03 | Identity product code (`UINT`) |
| CIP-04 | Identity major/minor revision |
| CIP-05 | Identity status (`WORD`); not a process-state assertion |
| CIP-06 | Identity serial number (`UDINT`) |
| CIP-07 | Identity product name (`SHORT_STRING`) |
| ENIP-05 | UnregisterSession (`0x0066`) send, followed by local socket closure |
| ENIP-06 | Optional, not preselected: one unicast UDP ListIdentity request to the same target |

Encapsulation replies are checked for matching command, sender context, options,
session handle (where applicable) and payload limits. CIP checks validate CPF framing,
response service, additional-status lengths and successful Identity value lengths.
Stable metadata is compared between ListIdentity and CIP reads when one identity is
returned. Differences require investigation; gateways or configuration changes can
explain them. The dynamic status attribute is not compared.

Case statuses are `observed`, `unsupported`, `access_denied`, `protocol_anomaly`,
`inconclusive` and `not_run`; fuzz cases can also be `device_unresponsive`. The baseline records
a malformed reply or encapsulation rejection and continues while the stream remains usable;
`unexpected_replies` lists those cases. A timeout, disconnect or invalid encapsulation frame
stops it. A run can therefore be `completed` and still contain anomalies: check every case. The baseline suite
does not intentionally send malformed requests or invalid attribute paths.
No reply is specified for UnregisterSession, so the suite cannot assert remote session
deletion. Check device logs or vendor instrumentation for that assertion.

## Evidence and Reports

PDF reports use the same layout as the USB reports. They open with the overall result, run
summary, result counts, checks at a glance and required actions, followed by device details,
detailed evidence and review decisions. `FAIL` means that a result needs review, not that a
vulnerability is confirmed, and an overall `PASS` covers only the evaluated protocol checks. The optional packet appendix displays
recorded requests and responses in hex and printable ASCII. The GUI also saves exact
exchanges in a separate JSON evidence file. CLI `--output` supports `.pdf` and `.json`;
standard output remains JSON. Characters unsupported by the PDF font are shown as
Unicode escapes. An SHA-256 digest covers the sorted-key JSON serialization of the
exchange list; it is not an authenticity signature.

`developer_review_candidates` separates observed protocol anomalies from confirmed
security findings. Entries include the expected structural behavior, actual result,
evidence indices and suggested verification. JSON reports provide CLI reproduction arguments,
but sender contexts and session handles will naturally change on another run.
Before submitting a device bug, attach the exact hardware/firmware, expected vendor
behavior, source network, logs, reproducibility and any demonstrated operational impact.
Do not assign vulnerability severity solely because the client rejected a response.
Only explicitly saved operator decisions are exported. Review decisions other than
**Not assessed** require evidence or a rationale; they are not machine-verified results.
Reports are local files without encryption or signing. Store them in an
approved evidence location and avoid entering passwords or other secrets in notes.
Keep original packet captures, change approvals and inventory records separately when
your evidence handling process requires them.

## Project Status

- `main.py`: desktop launcher and bounded CLI.
- `ui.py`: Tkinter inventory, review and evidence workflow; network work runs off the UI thread.
- `report_center.py`: saved-report browser with search, filters, open and delete.
- `modules/discovery.py`: bounded TCP ListIdentity exchange and defensive packet parser.
- `modules/security.py`: attack-surface catalog and evidence-required review decisions.
- `modules/live_tests.py`: bounded live suite, result classifications and coverage matrix.
- `modules/fuzz_tests.py`: separately authorized bounded CIP and encapsulation/session negative tests.
- `modules/write_tests.py`: isolated-bench same-value Identity write-denial checks.
- `modules/write_simulation.py`: offline synthetic write example; no network traffic.
- `modules/policy.py`: optional approved read-access policy comparison.
- `modules/cip_security.py`: offline CIP Security configuration and certificate evidence.
- `modules/test_plan.py`: 46-case workbook coverage mapping.
- `core/connection.py`, `core/session.py`, `core/cip.py`: bounded encapsulation transport,
  session lifecycle, CPF/CIP parsing and allowlisted Identity reads.
- `reports/report.py`, `reports/pdf.py`: scoped assessment and PDF report generation.
- `tests/`: offline protocol, CLI, report and native desktop workflow tests.

## Coverage Limits and Device Profiles

No generic framework can guarantee **all EtherNet/IP/CIP test cases**. Coverage depends
on the applicable ODVA specifications, device capabilities, vendor objects and security
requirements. The `coverage` command explicitly shows these gaps:

- Broadcast UDP discovery, implicit I/O, connected messaging, ownership and routed CIP: not implemented.
- Vendor objects, tags, assemblies and negative-access assertions: require a device profile.
- CIP Security TLS/DTLS handshakes and certificate chain validation: not implemented; offline
  evidence review only.
- CIP Safety, Motion, Sync and other specialized profiles: not implemented.
- CVE applicability and exact firmware matching: manual review only.
- Process writes, resets, mode/firmware changes and exhaustion: excluded. Live writes are limited
  to the same-value Identity checks, and fuzzing to the eight opt-in cases described above.
- The 46 workbook cases are retained in the coverage output with SRS references,
  associated live cases, and explicit coverage limits; the workbook's generic pass/fail
  criteria are not treated as device-specific expected results.

To define device-specific cases, collect vendor/model, hardware series, exact firmware
build, EDS or documented object/service map, expected access policy, network topology
and isolated-lab/recovery arrangements. A justified complete test plan must trace each
requirement to a case with expected results; unsupported capabilities should have an
explicit applicability decision, not a blanket pass.

## Next Increments

1. Import approved packet captures offline: inventory, explicit/implicit traffic and
	 engineering/I/O peer relationships, without replay or network requests.
2. Extend the existing Identity-only read allowlist using a reviewed device profile and
   expected results, first against a simulator and then approved isolated hardware.
3. Add exact model/hardware/firmware advisory correlation with source and applicability
	 evidence, without assuming that identity revision establishes a vulnerability.
4. Add assessment persistence, trusted evidence manifests and richer report formats.

Disruptive testing is not part of this implementation. Any separate robustness testing
needs its own isolated-lab scope, resource limits, instrumentation and recovery criteria.

## Verification

```powershell
Push-Location plugins\ethernetip
python -m unittest discover -s tests -v
Pop-Location
```

The tests use synthetic packets and mocked sockets. Native Tkinter UI tests need a
desktop/display and exercise normal and compact window sizes. Verified locally with
Python 3.14 on Windows; other supported interpreter versions have not been tested here.
No live controller interoperability, physical process safety or vendor conformance has
been validated.

## References

- [ODVA EtherNet/IP](https://www.odva.org/technology-standards/key-technologies/ethernet-ip/)
- [ODVA CIP Security](https://www.odva.org/technology-standards/key-technologies/cip-security/)
- [NIST SP 800-82 Rev. 3: Guide to OT Security](https://csrc.nist.gov/pubs/sp/800/82/r3/final)
- [CISA ICS advisories](https://www.cisa.gov/news-events/ics-advisories)

Use the applicable ODVA specifications and device-vendor documentation for normative
protocol details. The NIST publication page was consulted for OT safety, reliability
and performance considerations. ODVA page contents could not be retrieved during this
implementation; the links are reference starting points, not a claim of a completed
standards or advisory review.