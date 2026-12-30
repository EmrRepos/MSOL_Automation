"""Sequential, evidence-labelled suite execution; no automatic protocol guessing."""

from copy import deepcopy
from datetime import datetime
from time import monotonic
from uuid import uuid4

from serial.tools import list_ports

from core import hardware_helpers
from core.serial_evidence import inspect_cdc_driver


SUITE_NAME = "Standard USB Validation"
STANDARD = (
    "Enumeration Validation", "Descriptor Validation", "Descriptor Robustness Test",
    "Endpoint Validation", "CDC Validation", "HID Validation", "Storage Validation",
)
STRESS = ("Enumeration Stress Test", "Stability Validation")


def _id(value):
    text = str(value or "").upper().removeprefix("0X")
    return text.zfill(4) if text not in ("", "N/A", "NONE") else ""


def refresh_device(selected):
    """Refresh COM presence and identity without opening the port or using cached WMI."""
    matches = [
        port for port in list_ports.comports()
        if port.device.upper() == str(selected.get("port", "")).upper()
    ]
    if len(matches) != 1:
        raise ConnectionError("Selected COM port is absent or ambiguous; suite stopped.")
    port = matches[0]
    for key, value in (("vid", port.vid), ("pid", port.pid)):
        expected = _id(selected.get(key))
        actual = f"{value:04X}" if value is not None else ""
        if expected != actual:
            raise ConnectionError(f"Device {key.upper()} changed; reselect the device.")
    serial = selected.get("serial")
    if serial and serial not in ("N/A", "Unknown") and serial != port.serial_number:
        raise ConnectionError("Device serial number changed or is unavailable.")
    if not serial or serial in ("N/A", "Unknown"):
        expected_hwid = selected.get("device_id")
        if expected_hwid and expected_hwid != "N/A" and expected_hwid.upper() != port.hwid.upper():
            raise ConnectionError("Device hardware identity changed; reselect the device.")
    updated = dict(selected)
    updated.update(
        status="Connected", name=port.description or port.device,
        manufacturer=port.manufacturer or "Unknown",
        serial=port.serial_number or "N/A",
    )
    return updated


def overall_status(rows):
    statuses = {row["status"] for row in rows}
    for status in ("CANCELLED", "ERROR", "FAIL", "BLOCKED"):
        if status in statuses:
            return status
    return "PASS" if "PASS" in statuses else "BLOCKED"


def descriptor_checks(info, device):
    for field, key in (("idVendor", "vid"), ("idProduct", "pid")):
        actual, expected = _id(info.get(field)), _id(device.get(key))
        yield (actual == expected if actual and expected else None), (
            f"{field}={actual}, selected OS device={expected}"
        )
    for field in ("bcdUSB", "bcdDevice"):
        value = info.get(field)
        yield (value.replace(".", "").isdecimal() if value else None), (
            f"{field}={value}, expected decimal BCD digits"
        )
    for field in ("bDeviceClass", "bDeviceSubClass", "bDeviceProtocol"):
        value = info.get(field)
        yield (0 <= value <= 255 if value is not None else None), f"{field}={value}, expected byte"
    # PyUSB speed codes; SuperSpeed encodes the EP0 size as an exponent.
    sizes = {1: (8,), 2: (8, 16, 32, 64), 3: (64,), 4: (9,), 5: (9,)}
    speed = info.get("speed")
    packet = info.get("bMaxPacketSize0")
    expected = sizes.get(speed)
    valid = packet in expected if expected and packet is not None else None
    yield valid, f"Speed code {speed}: bMaxPacketSize0={packet}, expected {expected}"
    count = info.get("bNumConfigurations")
    yield count > 0 if count is not None else None, f"bNumConfigurations={count}, expected >=1"
    for label, index in info.get("string_indices", {}).items():
        if index:
            value = info["strings"].get(label)
            yield (None if value is None else bool(value.strip()) and "\0" not in value
                   and len(value.encode("utf-16-le")) <= 252), (
                f"{label} index {index}: {value!r}, expected nonblank text without NUL, <=126 UTF-16 units"
            )
    cfg = info.get("config")
    if not cfg or not info.get("interfaces_available"):
        yield None, "Active configuration and interface evidence unavailable"
        return
    attrs = cfg.get("bmAttributes")
    yield (attrs & 0x9F == 0x80 if attrs is not None else None), (
        f"bmAttributes={attrs}, expected bit 7 set and bits 0-4 clear; "
        f"bMaxPower={cfg.get('bMaxPower')} (raw declaration, not measured)"
    )
    power = cfg.get("bMaxPower")
    if power is not None and speed in sizes:
        unit = 8 if speed >= 4 else 2
        yield 0 <= power <= 255, f"Declared maximum bus current: {power * unit} mA ({unit} mA/unit)"
    else:
        yield None, "Cannot decode declared current without speed and bMaxPower"
    settings = [(i.get("bInterfaceNumber"), i.get("bAlternateSetting")) for i in info["interfaces"]]
    if any(None in pair for pair in settings):
        yield None, "Missing interface number or alternate setting"
        return
    number = cfg["bNumInterfaces"]
    defaults = {n for n, alt in settings if alt == 0}
    valid = (number > 0 and defaults == set(range(number))
             and len(set(settings)) == len(settings)
             and all(n in defaults for n, _ in settings))
    yield valid, f"Expected {number} interfaces with unique settings and alternate 0; observed {settings}"


def endpoint_checks(info):
    speed = info.get("speed")
    owners = {}
    for interface in info["interfaces"]:
        number = interface.get("bInterfaceNumber")
        label = f"Interface {number} alt {interface.get('bAlternateSetting')}"
        if "endpoint_error" in interface:
            yield None, f"{label}: {interface['endpoint_error']}"
            continue
        endpoints = interface.get("endpoints", [])
        count = interface.get("bNumEndpoints")
        yield (len(endpoints) == count if count is not None else None), (
            f"{label}: expected {count} endpoints, observed {len(endpoints)}"
        )
        seen = set()
        for ep in endpoints:
            address, attrs, raw = (ep.get(k) for k in ("bEndpointAddress", "bmAttributes", "wMaxPacketSize"))
            if None in (address, attrs, raw):
                yield None, f"{label}: incomplete endpoint descriptor"
                continue
            kind = ("control", "isochronous", "bulk", "interrupt")[attrs & 3]
            direction = "IN" if address & 128 else "OUT"
            size = raw & 0x7FF
            unique = address not in seen and owners.setdefault(address, number) == number
            seen.add(address)
            valid = unique and not address & 0x70 and address & 15 != 0 and not raw & 0xE000
            if kind == "bulk":
                valid &= size in {1: (), 2: (8, 16, 32, 64), 3: (512,), 4: (1024,), 5: (1024,)}.get(speed, ())
            elif kind == "interrupt":
                valid &= 0 < size <= {1: 8, 2: 64}.get(speed, 1024)
            elif kind == "isochronous":
                valid &= speed != 1 and size <= (1023 if speed == 2 else 1024)
            else:
                valid &= size in {1: (8,), 2: (8, 16, 32, 64), 3: (64,), 4: (512,), 5: (512,)}.get(speed, ())
            transactions = raw >> 11 & 3
            valid &= transactions == 0 or (speed == 3 and kind in ("interrupt", "isochronous") and transactions < 3)
            yield (valid if speed in (1, 2, 3, 4, 5) else None), (
                f"{label}: 0x{address:02X} {direction} {kind}, {size} bytes; "
                f"address unique={unique}, speed code={speed}, raw wMaxPacketSize={raw}"
            )


def apply_checks(row, checks):
    for valid, detail in checks:
        status = "BLOCKED" if valid is None else "PASS" if valid else "FAIL"
        row["details"].append(f"[{status}] {detail}")
        if row["status"] == "PASS" or (row["status"] == "BLOCKED" and status == "FAIL"):
            row["status"] = status


class ApplicableSuite:
    def __init__(self, plugins, refresh=refresh_device, read_descriptors=None):
        self.plugins = plugins
        self.refresh = refresh
        self.read_descriptors = read_descriptors or hardware_helpers.read_descriptors

    def run(
        self, device, hardware, cancel, logger, progress, update,
        duration_seconds=0, interval_seconds=30,
    ):
        if type(duration_seconds) is not int or not 0 <= duration_seconds <= 600:
            raise ValueError("Validation duration must be 0 to 600 seconds.")
        if type(interval_seconds) is not int or not 1 <= interval_seconds <= 60:
            raise ValueError("Validation interval must be 1 to 60 seconds.")
        if not duration_seconds:
            return self._run_once(device, hardware, cancel, logger, progress, update)
        started = monotonic()
        deadline = started + duration_seconds
        aggregate = None
        round_number = 0
        progress(0)
        while True:
            round_number += 1
            logger(f"[INFO] Revalidation sample {round_number}; fresh identity and descriptor observations.")
            sample = self._run_once(device, hardware, cancel, logger, lambda value: None, update)
            if aggregate is None:
                aggregate = deepcopy(sample)
                for row in aggregate["results"]:
                    row["samples"] = []
            for row, observed in zip(aggregate["results"], sample["results"]):
                samples = row["samples"]
                samples.append(deepcopy(observed))
                worst = next(
                    (status for status in ("CANCELLED", "ERROR", "FAIL", "BLOCKED", "PASS", "SKIPPED")
                     if any(item["status"] == status for item in samples)),
                    "BLOCKED",
                )
                representative = next(item for item in reversed(samples) if item["status"] == worst)
                row.update(deepcopy(representative))
                row["samples"] = samples
                row["duration"] = round(sum(item["duration"] for item in samples), 3)
                row["sample_count"] = len(samples)
                row["status_counts"] = {
                    status: sum(item["status"] == status for item in samples)
                    for status in dict.fromkeys(item["status"] for item in samples)
                }
                row["details"] = [
                    f"Revalidation: {len(samples)} samples; " +
                    ", ".join(f"{key}: {value}" for key, value in row["status_counts"].items()) +
                    ". Earlier failures or blocked observations are not hidden by later passes.",
                    *representative["details"],
                ]
                update(deepcopy(row))
            elapsed = monotonic() - started
            progress(min(99, int(100 * elapsed / duration_seconds)))
            if cancel.is_set() or sample.get("identity_lost") or monotonic() >= deadline:
                break
            # Never overlap requests or catch up with bursts after slow native calls.
            next_sample = min(deadline, monotonic() + interval_seconds)
            while monotonic() < next_sample:
                if cancel.wait(min(1.0, next_sample - monotonic())):
                    break
                progress(min(99, int(100 * (monotonic() - started) / duration_seconds)))
            if cancel.is_set():
                break
        aggregate["finished"] = datetime.now().isoformat(timespec="seconds")
        aggregate["validation"] = {
            "requested_seconds": duration_seconds, "interval_seconds": interval_seconds,
            "elapsed_seconds": round(monotonic() - started, 3), "rounds": round_number,
            "completed": not cancel.is_set() and not sample.get("identity_lost"),
        }
        aggregate["identity_lost"] = sample.get("identity_lost", False)
        aggregate["status"] = overall_status(aggregate["results"])
        if cancel.is_set():
            aggregate["status"] = "CANCELLED"
            for row in aggregate["results"]:
                row["status"] = "CANCELLED"
                row["details"].append("Revalidation stopped before the full observation window completed.")
                update(deepcopy(row))
        if not cancel.is_set() and not aggregate["identity_lost"]:
            progress(100)
        logger(
            "[INFO] Revalidation observes USB/OS evidence only, not device protocol acceptance. "
            "Unavailable descriptors remain unavailable regardless of duration."
        )
        return aggregate

    def _run_once(self, device, hardware, cancel, logger, progress, update):
        result = {
            "run_id": uuid4().hex,
            "suite": SUITE_NAME,
            "started": datetime.now().isoformat(timespec="seconds"),
            "device": deepcopy(device),
            "mode": "LIVE HARDWARE + OS METADATA" if hardware else "METADATA ONLY (NO LIVE DEVICE I/O)",
            "results": [],
            "report_errors": [],
        }
        names = STANDARD
        for name in names:
            result["results"].append({
                "profile": name, "status": "PENDING", "duration": 0.0,
                "evidence": "", "details": [], "log": [],
            })
        for row in result["results"]:
            update(deepcopy(row))
        progress(0)
        stopped_reason = None
        descriptors = None
        descriptor_error = "Hardware mode is disabled."
        for index, row in enumerate(result["results"]):
            name = row["profile"]
            started = monotonic()
            row["started"] = datetime.now().isoformat(timespec="seconds")
            logger(f"[{datetime.now():%Y-%m-%d %H:%M:%S}] START CHECK: {name}")
            try:
                if cancel.is_set():
                    row.update(status="CANCELLED", details=["Stop requested; no further device operations."])
                elif stopped_reason:
                    row.update(status="BLOCKED", details=[stopped_reason])
                else:
                    row["status"] = "RUNNING"
                    update(deepcopy(row))

                    def log(message):
                        row["log"].append(str(message))
                        logger(f"[{name}] {message}")

                    # Even metadata-only runs refresh OS identity; no cached Connected flag.
                    current = self.refresh(device)
                    row["observed_at"] = datetime.now().isoformat(timespec="seconds")
                    row["observed_device"] = deepcopy(current)
                    row["evidence"] = "Fresh OS port identity + selected-device metadata"
                    if hardware and name == "Descriptor Validation":
                        ok, info = self.read_descriptors(
                            current.get("vid"), current.get("pid"), log,
                            require_unique=True,
                        )
                        if ok:
                            descriptors = info
                            descriptor_error = ""
                        else:
                            descriptor_error = f"Live descriptor access unavailable: {info}"
                    if cancel.is_set():
                        row.update(status="CANCELLED", details=["Stop requested after current I/O completed."])
                    else:
                        self._execute(
                            row, current, hardware, descriptors, descriptor_error,
                            log,
                        )
                    # Catch disappearance during the operation before proceeding to another test.
                    self.refresh(device)
            except ConnectionError as error:
                stopped_reason = str(error)
                row.update(status="ERROR", details=[stopped_reason])
                logger(f"[ERROR] {stopped_reason}")
            except Exception as error:
                row.update(status="ERROR", details=[f"{type(error).__name__}: {error}"])
                logger(f"[ERROR] {name}: {error}")
            row["duration"] = round(monotonic() - started, 3)
            row["finished"] = datetime.now().isoformat(timespec="seconds")
            if cancel.is_set() and row["status"] not in ("SKIPPED", "BLOCKED", "ERROR"):
                row.update(status="CANCELLED", details=row["details"] + ["Cancellation requested."])
            update(deepcopy(row))
            logger(f"[{row['status']}] {name}: {'; '.join(map(str, row['details']))}")
            logger(
                f"[{datetime.now():%Y-%m-%d %H:%M:%S}] STOP CHECK: {name} | "
                f"{row['status']} | {row['duration']}s"
            )
            logger("--------------------")
            progress(round(100 * (index + 1) / len(names)))
        result["finished"] = datetime.now().isoformat(timespec="seconds")
        result["identity_lost"] = stopped_reason is not None
        result["status"] = overall_status(result["results"])
        return result

    def _execute(
        self, row, device, hardware, descriptors, descriptor_error, log,
    ):
        name = row["profile"]
        info = descriptors or {}
        interfaces = info.get("interfaces", [])
        if name == "Descriptor Validation" and hardware and not descriptors:
            row.update(status="BLOCKED", details=[descriptor_error])
            return
        if name == "Endpoint Validation":
            if not info.get("interfaces_available"):
                row.update(status="BLOCKED", details=[
                    descriptor_error or "Interface/endpoint descriptors unavailable; no metadata-only pass."
                ])
                return
            row.update(
                status="PASS" if interfaces else "BLOCKED",
                evidence="Live USB configuration descriptors (snapshot this run)",
                details=[] if interfaces else ["No interface evidence."],
            )
            apply_checks(row, endpoint_checks(info))
            if row["status"] == "PASS" and not any(i.get("endpoints") for i in interfaces):
                row.update(status="SKIPPED", details=["No non-default endpoints declared."])
            return
        class_codes = {"CDC Validation": (2, 10), "HID Validation": (3,), "Storage Validation": (8,)}
        class_names = {"CDC Validation": "CDC", "HID Validation": "HID", "Storage Validation": "Mass Storage"}
        if name in class_codes:
            if info.get("interfaces_available"):
                found = any(i.get("bInterfaceClass") in class_codes[name] for i in interfaces)
                if not found:
                    row.update(status="SKIPPED", details=["No matching interface in live descriptors."])
                    return
                device = dict(device, usb_class=class_names[name])
                row["evidence"] = "Live interface descriptors + fresh OS port metadata"
            elif hardware:
                if name == "CDC Validation":
                    driver = inspect_cdc_driver(device)
                    row["driver_evidence"] = driver
                    if driver["confirmed"]:
                        device = dict(device, usb_class="CDC")
                        row["evidence"] = "Exact-port CDC driver evidence"
                    else:
                        row.update(status="BLOCKED", details=[
                            driver["details"], "Raw interface descriptors also unavailable.",
                        ])
                        return
                else:
                    row.update(status="BLOCKED", details=[
                        "OS class label alone does not verify presence/absence of this USB interface; "
                        "live descriptors unavailable. CDC evidence does not rule out composite HID/storage interfaces."
                    ])
                    return
            elif device.get("usb_class") != class_names[name]:
                row.update(
                    status="BLOCKED" if device.get("usb_class") in ("Unknown", "Vendor Specific", "Composite", "N/A", None) else "SKIPPED",
                    details=["Matching interface not established; interface descriptors unavailable."],
                )
                return
        # Common plugins here validate metadata; hardware evidence is appended explicitly.
        outcome = self.plugins[name]().execute(device, log, hardware if name == "CDC Validation" else False)
        if outcome.get("status") not in ("PASS", "FAIL", "ERROR", "BLOCKED", "CANCELLED"):
            raise ValueError(f"Invalid plugin result: {outcome}")
        row.update(status=outcome["status"], details=list(outcome.get("details", [])))
        if name == "CDC Validation":
            row["evidence"] += f" + {outcome.get('evidence', 'passive serial observation')}" if hardware else " (no live serial data)"
            if hardware:
                if "driver_evidence" not in row:
                    row["driver_evidence"] = inspect_cdc_driver(device)
                row["details"].append(row["driver_evidence"]["details"])
        if name == "Descriptor Validation" and hardware:
            row["evidence"] = "Live USB descriptors + fresh OS identity + selected-device metadata"
            row["descriptor_snapshot"] = deepcopy(descriptors)
            apply_checks(row, descriptor_checks(info, device))
