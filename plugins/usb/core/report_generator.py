# core/report_generator.py

import csv
import ast
import re
import sys
from collections import Counter
from pathlib import Path
from dataclasses import asdict
from xml.sax.saxutils import escape

from datetime import datetime
from core.packet_analysis import AnalysisResult
from core.theme import STATUS_COLORS
from core.report_paths import REPORT_DIR, reserve_report_pair

if not getattr(sys, "frozen", False):
    sys.path.append(str(Path(__file__).resolve().parents[3]))

from framework.release_info import RELEASE_VERSION
from reportlab.platypus import (
    CondPageBreak,
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
)
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.pdfgen.canvas import Canvas

ABBREVIATIONS = (
    ("USB", "Universal Serial Bus"), ("OS", "Operating System"),
    ("VID", "Vendor Identifier"), ("PID", "Product Identifier"),
    ("COM", "Serial communications port"), ("CDC", "Communications Device Class"),
    ("ACM", "Abstract Control Model"), ("HID", "Human Interface Device"),
    ("PnP", "Plug and Play"), ("WMI", "Windows Management Instrumentation"),
    ("I/O", "Input/Output"), ("RX", "Received data"), ("TX", "Transmitted data"),
    ("PDF", "Portable Document Format"), ("CSV", "Comma-Separated Values"),
    ("ID", "Identifier"), ("Mfr", "Manufacturer"), ("HEX", "Hexadecimal"),
    ("pyusb", "Python USB access library"),
    ("N/A", "Not available / not applicable"), ("INFO", "Information"),
    ("WARN", "Warning"), ("s", "Seconds"), ("ms", "Milliseconds"),
    ("bcd", "Binary-Coded Decimal"), ("usbser", "Windows USB serial class driver"),
)
FIELD_LABELS = {
    "vid": "VID", "pid": "PID", "usb_class": "USB class", "pnp_class": "PnP class",
    "device_id": "Device identity", "idVendor": "Vendor ID", "idProduct": "Product ID",
    "bDeviceClass": "Device class", "bDeviceSubClass": "Device subclass",
    "bDeviceProtocol": "Device protocol", "bcdUSB": "USB version",
    "bcdDevice": "Device release", "bMaxPacketSize0": "Maximum packet size (endpoint 0)",
    "bNumConfigurations": "Number of configurations", "bInterfaceClass": "Interface class",
    "bEndpointAddress": "Endpoint address",
}

RESULT_MEANINGS = {
    "PASS": "The stated check succeeded.",
    "FAIL": "An evaluated requirement failed.",
    "BLOCKED": "Evidence or access is unavailable.",
    "SKIPPED": "The check is not applicable.",
    "ERROR": "An operation or report failed.",
    "CANCELLED": "The check did not finish.",
}
OVERALL_MEANINGS = {
    "PASS": "The evaluated checks passed. This does not establish firmware security.",
    "FAIL": "At least one evaluated requirement failed.",
    "BLOCKED": "Evidence or access was unavailable for at least one check.",
    "SKIPPED": "No applicable check was evaluated.",
    "ERROR": "An operation, history save or report save failed.",
    "CANCELLED": "The run was stopped before it finished.",
}
RESULT_ACTIONS = {
    "FAIL": "Review the failed check's evidence against its requirements.",
    "BLOCKED": "Review the missing evidence or access, then repeat the check when available.",
    "ERROR": "Review the recorded error and resolve it before repeating the check.",
    "CANCELLED": "Repeat the check if a complete result is required.",
}
RESULT_COLORS = {status: colors.HexColor(value) for status, value in STATUS_COLORS.items()}
MAX_ACTION_REASONS = 5


def action_reasons(row):
    """Return labelled lines explaining a non-passing row, never its passing checks.

    Lines tagged with the row's own status are the actual cause. Without any,
    the recorded details are shown as details rather than claimed as the reason.
    """
    tag = f"[{row['status']}]"
    for source in (row["details"], row.get("log", [])):
        reasons = [str(line)[len(tag):].strip() for line in source if str(line).startswith(tag)]
        if reasons:
            label = "Reason"
            break
    else:
        label = "Recorded detail"
        reasons = [str(line) for line in row["details"] if not str(line).startswith("[PASS]")]
    reasons = list(dict.fromkeys(reasons)) or ["No detail recorded."]
    shown = reasons[:MAX_ACTION_REASONS]
    lines = {
        label if len(shown) == 1 else f"{label} {index}": reason
        for index, reason in enumerate(shown, 1)
    }
    if len(reasons) > len(shown):
        lines["More"] = f"{len(reasons) - len(shown)} further item(s) in Detailed evidence or the diagnostic log."
    return lines


USB_SPEEDS = {
    1: "Low speed (1.5 Mbps)", 2: "Full speed (12 Mbps)", 3: "High speed (480 Mbps)",
    4: "SuperSpeed (5 Gbps)", 5: "SuperSpeed Plus (10 Gbps)",
}
USB_CLASSES = {
    0x01: "Audio", 0x02: "Communications", 0x03: "HID", 0x07: "Printer", 0x08: "Mass Storage",
    0x09: "Hub", 0x0A: "CDC Data", 0x0B: "Smart Card", 0x0E: "Video", 0xE0: "Wireless Controller",
    0xEF: "Miscellaneous", 0xFE: "Application Specific", 0xFF: "Vendor Specific",
}


def _code(value, name=None):
    if not isinstance(value, int):
        return value
    return f"0x{value:02X} ({name})" if name else f"0x{value:02X}"


def _functional_text(item):
    """Describe one class-specific interface descriptor on a single line."""
    if "error" in item:
        return f"{item['error']}; raw {item.get('raw')}"
    parts = []
    if "bcdCDC" in item:
        parts.append(f"CDC version {item['bcdCDC']}")
    if "bmCapabilities" in item:
        parts.append(f"Capabilities {_code(item['bmCapabilities'], ', '.join(item.get('capabilities', [])))}")
    if "bDataInterface" in item:
        parts.append(f"data interface {item['bDataInterface']}")
    if "bMasterInterface" in item:
        parts.append(f"Master interface {item['bMasterInterface']}")
        parts.append(f"slave interface {', '.join(map(str, item['bSlaveInterfaces']))}")
    return "; ".join(parts) or f"raw {item.get('raw', 'not recorded')}"


def _endpoint_text(endpoint):
    attrs, raw = endpoint.get("bmAttributes"), endpoint.get("wMaxPacketSize")
    if not isinstance(attrs, int) or not isinstance(raw, int):
        return "Incomplete endpoint descriptor"
    kind = ("Control", "Isochronous", "Bulk", "Interrupt")[attrs & 3]
    direction = "IN" if endpoint["bEndpointAddress"] & 0x80 else "OUT"
    text = f"{kind} {direction}, {raw & 0x7FF} bytes"
    if raw >> 11 & 3:
        text += f" x {(raw >> 11 & 3) + 1}"
    if endpoint.get("bInterval") is not None:
        text += f", interval {endpoint['bInterval']}"
    return text


def readable_snapshot(info):
    """Decode a raw USB descriptor snapshot for people; the stored evidence is unchanged."""
    if not isinstance(info, dict):
        return info
    shown = {key: value for key, value in info.items() if key not in ("config", "interfaces")}
    if info.get("speed") in USB_SPEEDS:
        shown["speed"] = USB_SPEEDS[info["speed"]]
    config = info.get("config")
    if isinstance(config, dict):
        attrs, power = config.get("bmAttributes"), config.get("bMaxPower")
        details = {"Interfaces": config.get("bNumInterfaces"), "Value": config.get("bConfigurationValue")}
        if config.get("wTotalLength") is not None:
            details["Total length"] = f"{config['wTotalLength']} bytes"
        if isinstance(attrs, int):
            details["Attributes"] = _code(attrs, ("self-powered" if attrs & 0x40 else "bus-powered")
                                         + (", remote wakeup" if attrs & 0x20 else ""))
        if isinstance(power, int):
            details["Maximum power"] = f"{power * (8 if (info.get('speed') or 0) >= 4 else 2)} mA"
        shown["Configuration"] = details
    else:
        shown["Configuration"] = config
    interfaces = info.get("interfaces")
    if not interfaces:
        shown["Interfaces"] = interfaces
        return shown
    for position, interface in enumerate(interfaces):
        if not isinstance(interface, dict):
            shown[f"Interface item {position + 1}"] = interface
            continue
        code, subclass = interface.get("bInterfaceClass"), interface.get("bInterfaceSubClass")
        details = {
            "Class": _code(code, USB_CLASSES.get(code)),
            "Subclass": _code(subclass, "Abstract Control Model" if (code, subclass) == (2, 2) else None),
            "Protocol": _code(interface.get("bInterfaceProtocol")),
            "Endpoints declared": interface.get("bNumEndpoints"),
        }
        for index, item in enumerate(interface.get("class_specific", []), 1):
            family = "CDC" if code == 2 else "Class-specific"
            label = f"{family} {item.get('name')}"
            details[f"{label} ({index})" if label in details else label] = _functional_text(item)
        if "endpoint_error" in interface:
            details["Endpoint error"] = interface["endpoint_error"]
        for index, endpoint in enumerate(interface.get("endpoints", []), 1):
            address = endpoint.get("bEndpointAddress")
            label = f"Endpoint 0x{address:02X}" if isinstance(address, int) else f"Endpoint item {index}"
            details[f"{label} ({index})" if label in details else label] = (
                _endpoint_text(endpoint) if isinstance(address, int) else "Incomplete endpoint descriptor")
        label = f"Interface {interface.get('bInterfaceNumber', position)}"
        if interface.get("bAlternateSetting"):
            label += f" alt {interface['bAlternateSetting']}"
        shown[f"{label} (item {position + 1})" if label in shown else label] = details
    return shown


def readable_pairs(value, prefix=""):
    """Flatten structured evidence into (label, value) pairs, never an inline dictionary."""
    if isinstance(value, dict):
        pairs = []
        for key, child in value.items():
            label = FIELD_LABELS.get(key)
            if label is None:
                label = str(key).replace("_", " ")
                label = re.sub(r"(?<=[a-z])(?=[A-Z])", " ", label)
            pairs.extend(readable_pairs(child, f"{prefix} / {label}" if prefix else label))
        return pairs or [(prefix, "None recorded")]
    if isinstance(value, (list, tuple)):
        pairs = []
        for index, child in enumerate(value, 1):
            pairs.extend(readable_pairs(child, f"{prefix} / item {index}"))
        return pairs or [(prefix, "None recorded")]
    if isinstance(value, str):
        if value.rstrip().endswith(("}", "]")) and len(value) <= 65536:
            for start in sorted({value.find(char) for char in ("{", "[") if char in value}):
                try:
                    parsed = ast.literal_eval(value[start:])
                except (ValueError, SyntaxError, TypeError, RecursionError):
                    continue
                if isinstance(parsed, (dict, list, tuple)):
                    heading = value[:start].strip().rstrip(":")
                    return readable_pairs(parsed, f"{prefix} / {heading}" if prefix and heading else prefix or heading)
    if isinstance(value, bool):
        value = "Yes" if value else "No"
    elif value is None:
        value = "Not available"
    return [(prefix, str(value))]


def readable_lines(value, prefix=""):
    """Flatten structured evidence into labelled lines."""
    return [f"{label}: {text}" if label else text for label, text in readable_pairs(value, prefix)]


def readable_text(value):
    return "\n".join(f"- {line}" for line in readable_lines(value))


class _NumberedCanvas(Canvas):
    """Defer page output so the footer can show the total page count."""

    def __init__(self, *args, footer="", **kwargs):
        super().__init__(*args, **kwargs)
        self._footer = footer
        self._pages = []

    def showPage(self):
        self._pages.append(dict(self.__dict__))
        self._startPage()

    def save(self):
        total = len(self._pages)
        for number, page in enumerate(self._pages, 1):
            self.__dict__.update(page)
            self.setStrokeColor(RULE_COLOR)
            self.line(MARGIN, 14 * mm, A4[0] - MARGIN, 14 * mm)
            self.setFillColor(colors.HexColor("#52657A"))
            self.setFont("Helvetica", 8)
            self.drawString(MARGIN, 10 * mm, self._footer)
            self.drawRightString(A4[0] - MARGIN, 10 * mm, f"Page {number} of {total}")
            super().showPage()
        super().save()


MARGIN = 18 * mm
CONTENT_WIDTH = A4[0] - 2 * MARGIN
RULE_COLOR = colors.HexColor("#CBD6E2")
HEADER_COLOR = colors.HexColor("#243247")
LABEL_COLOR = colors.HexColor("#E8EEF5")
# A table row cannot continue on the next page, so long values use several rows.
MAX_CELL_CHARACTERS = 1200


class PdfReport:
    """Shared layout for USB PDF reports: banner, compact tables and numbered footer."""

    def __init__(self):
        self.story = []
        self.texts = []
        base = getSampleStyleSheet()
        body = ParagraphStyle("Body", parent=base["Normal"], fontSize=9, leading=11.5,
                              textColor=HEADER_COLOR)
        bold = ParagraphStyle("Bold", parent=body, fontName="Helvetica-Bold")
        self.styles = {
            "Title": ParagraphStyle("ReportTitle", parent=base["Title"], fontSize=18, leading=22,
                                    alignment=0, spaceAfter=6, textColor=HEADER_COLOR),
            "Heading2": ParagraphStyle("Section", parent=base["Heading2"], fontSize=13, leading=16,
                                       spaceBefore=12, spaceAfter=5, textColor=HEADER_COLOR),
            "Heading3": ParagraphStyle("Subsection", parent=base["Heading3"], fontSize=10, leading=13,
                                       spaceBefore=8, spaceAfter=3, textColor=HEADER_COLOR),
            "Normal": body,
            "Bold": bold,
            "White": ParagraphStyle("White", parent=bold, textColor=colors.white),
            "Banner": ParagraphStyle("Banner", parent=bold, fontSize=16, leading=20, textColor=colors.white),
            "BannerText": ParagraphStyle("BannerText", parent=body, textColor=colors.white),
            "Log": ParagraphStyle("Log", parent=body, fontSize=8, leading=9.5),
        }

    def cell(self, value, style="Normal", markup=None):
        self.texts.append(str(value))
        content = markup if markup is not None else escape(str(value)).replace("\n", "<br/>")
        return Paragraph(content, self.styles[style])

    def text(self, value, style="Normal"):
        self.story.append(self.cell(value, style))
        if style in ("Normal", "Title"):
            self.story.append(Spacer(1, 4))

    def heading(self, value, level=2):
        # Keep a heading with the first rows below it. keepWithNext would instead move
        # a whole table to the next page and leave a large gap.
        self.story.append(CondPageBreak(30 * mm if level == 2 else 22 * mm))
        self.text(value, f"Heading{level}")

    def lines(self, value, style="Normal"):
        """Add one line per item, coloring a leading outcome tag such as [BLOCKED]."""
        for line in readable_lines(value):
            match = re.match(r"\[(\w+)\]", line)
            color = STATUS_COLORS.get(match[1]) if match else None
            markup = None
            if color:
                markup = f'<font color="{color}"><b>{match[0]}</b></font>{escape(line[match.end():])}'
                markup = markup.replace("\n", "<br/>")
            self.story.append(self.cell(line, style, markup))

    def table(self, rows, widths, commands=(), header=True):
        table = Table(rows, colWidths=[CONTENT_WIDTH * width for width in widths],
                      repeatRows=1 if header else 0, hAlign="LEFT")
        table.setStyle(TableStyle([
            *([("BACKGROUND", (0, 0), (-1, 0), HEADER_COLOR)] if header else []),
            ("GRID", (0, 0), (-1, -1), 0.4, RULE_COLOR),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("TOPPADDING", (0, 0), (-1, -1), 3), ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
            ("LEFTPADDING", (0, 0), (-1, -1), 5), ("RIGHTPADDING", (0, 0), (-1, -1), 5),
            *commands,
        ]))
        self.story.extend((table, Spacer(1, 6)))

    def facts(self, value):
        """Add structured evidence as label/value rows, pairing short values side by side."""
        rows = []
        commands = [("BACKGROUND", (0, 0), (0, -1), LABEL_COLOR)]
        open_row = False
        for label, text in readable_pairs(value):
            label = label[:1].upper() + label[1:]
            if len(label) <= 40 and len(text) <= 28 and "\n" not in text:
                pair = [self.cell(label, "Bold"), self.cell(text)]
                if open_row:
                    rows[-1][2:] = pair
                    commands.append(("BACKGROUND", (2, len(rows) - 1), (2, len(rows) - 1), LABEL_COLOR))
                else:
                    rows.append([*pair, "", ""])
                open_row = not open_row
                continue
            if open_row:
                commands.append(("SPAN", (1, len(rows) - 1), (3, len(rows) - 1)))
            open_row = False
            for start in range(0, max(1, len(text)), MAX_CELL_CHARACTERS):
                commands.append(("SPAN", (1, len(rows)), (3, len(rows))))
                rows.append([
                    self.cell(label if not start else "(continued)", "Bold"),
                    self.cell(text[start:start + MAX_CELL_CHARACTERS]), "", "",
                ])
        if open_row:
            commands.append(("SPAN", (1, len(rows) - 1), (3, len(rows) - 1)))
        self.table(rows, (0.24, 0.26, 0.24, 0.26), commands, header=False)

    def banner(self, title, detail, color):
        self.table([[[self.cell(title, "Banner"), self.cell(detail, "BannerText")]]], (1,), [
            ("BACKGROUND", (0, 0), (-1, -1), color),
            ("LEFTPADDING", (0, 0), (-1, -1), 12),
            ("TOPPADDING", (0, 0), (-1, -1), 8), ("BOTTOMPADDING", (0, 0), (-1, -1), 9),
        ], header=False)

    def abbreviations(self):
        """List only the abbreviations that this report uses."""
        content = "\n".join(self.texts)
        used = [
            pair for pair in ABBREVIATIONS
            if re.search(r"(?<![A-Za-z0-9'])" + re.escape(pair[0]) + r"(?![A-Za-z0-9])", content)
        ]
        if not used:
            return
        self.heading("Abbreviations")
        rows = [[self.cell(value, "White") for value in ("Short form", "Meaning") * 2]]
        for index in range(0, len(used), 2):
            left, right = used[index], used[index + 1] if index + 1 < len(used) else ("", "")
            rows.append([self.cell(left[0], "Bold"), self.cell(left[1]),
                         self.cell(right[0], "Bold"), self.cell(right[1])])
        self.table(rows, (0.13, 0.37, 0.13, 0.37))

    def save(self, path, title, footer):
        SimpleDocTemplate(
            str(path), pagesize=A4, title=title,
            leftMargin=MARGIN - 6, rightMargin=MARGIN - 6,  # The page frame adds 6 points of padding.
            topMargin=16 * mm, bottomMargin=20 * mm,
        ).build(self.story, canvasmaker=lambda *args, **kwargs: _NumberedCanvas(*args, footer=footer, **kwargs))


class ReportGenerator:

    def __init__(self):

        REPORT_DIR.mkdir(parents=True, exist_ok=True)

    def reserve_pair(self):
        return reserve_report_pair()

    @staticmethod
    def discard_report(path, logger):
        try:
            path.unlink(missing_ok=True)
        except OSError as error:
            logger(f"[ERROR] Cannot remove incomplete report {path}: {error}")

    def export_packet_analysis(self, result: AnalysisResult, base: Path, logger):
        """Export local packet evidence as PDF/CSV; report every export failure."""
        paths = {}
        errors = []
        summary = {
            "Source capture": result.source, "Capture SHA256": result.sha256,
            "Analysis completed (UTC)": result.analyzed_at,
            "Scope": "Whole hub; no target identity asserted",
            "Packets parsed": result.packets,
            "Payload records scanned": result.payload_records_scanned,
            "Payload bytes scanned": result.payload_bytes_scanned,
            "Payload records skipped": result.skipped_payload_records,
            "Truncated records": result.truncated_records,
            "Malformed records": result.malformed_records,
            "Finding groups": len(result.findings),
            "Bus/address pairs": sorted(result.devices),
            "Assessment": "Observations only; not a security PASS or certification",
        }
        try:
            pdf = PdfReport()
            pdf.text("USB Packet Security Analysis Report", "Title")
            if result.findings:
                pdf.banner(
                    f"{len(result.findings)} finding group(s) to review",
                    "Observations only; not a security PASS or certification.", RESULT_COLORS["BLOCKED"],
                )
            else:
                pdf.banner(
                    "No configured-rule matches",
                    "This does not establish that the device is secure.", RESULT_COLORS["SKIPPED"],
                )
            pdf.heading("Summary")
            pdf.facts({**summary, "Tool version": f"v{RELEASE_VERSION}"})
            pdf.heading("Action required")
            if result.findings:
                pdf.facts({
                    f"{index}. {finding.title} (bus {finding.bus}, address {finding.address})":
                    finding.recommendation
                    for index, finding in enumerate(result.findings, 1)
                })
            else:
                pdf.text("No configured-rule matches. This does not establish that the device is secure.")
            pdf.heading("Findings and observations")
            if not result.findings:
                pdf.text("No configured-rule matches. This does not establish that the device is secure.")
            for index, finding in enumerate(result.findings, 1):
                pdf.heading(f"{index}. {finding.title} [{finding.severity}] - {finding.verification}", 3)
                pdf.facts({
                    "Rule": finding.rule, "Bus": finding.bus, "Address": finding.address,
                    "Endpoint": f"0x{finding.endpoint:02x}" if finding.endpoint is not None else "Unknown",
                    "Occurrences": finding.occurrences, "Explanation": finding.explanation,
                    "Development follow-up": finding.recommendation,
                    "Packet evidence": [asdict(item) for item in finding.evidence],
                })
            pdf.heading("Appendix: coverage and limitations")
            pdf.lines([f"- {item}" for item in result.limitations])
            pdf.heading("Evidence reference guide")
            pdf.facts({
                "Frame": "1-based original PCAP frame number (Wireshark frame.number).",
                "File offset": "Byte offset of the PCAP record header, not the USB payload.",
                "Packet SHA256": "SHA-256 of captured USBPcap pseudoheader plus captured packet bytes.",
                "Payload SHA256": "SHA-256 of captured payload bytes after the USBPcap pseudoheader.",
                "Evidence samples": "Up to five examples per rule/bus/address/endpoint; occurrences counts matches.",
                "Severity": "MEDIUM is a triage priority for credential-like patterns, not confirmed impact.",
                "URB": "USB Request Block; not a device-protocol sequence number.",
                "UTC": "Coordinated Universal Time. SHA-256: Secure Hash Algorithm, 256-bit.",
                "USB / PCAP": "Universal Serial Bus / Packet Capture.",
            })
            pdf.save(
                base.with_suffix(".pdf"), "USB Packet Security Analysis Report",
                "Confidential test evidence | USB packet analysis",
            )
            paths["pdf"] = str(base.with_suffix(".pdf").resolve())
        except Exception as error:
            errors.append(f"PDF analysis report failed: {error}")
            logger(f"[ERROR] {errors[-1]}")
        fields = [
            "source", "capture_sha256", "analyzed_at", "scope", "packets",
            "payload_records_scanned", "payload_bytes_scanned", "skipped_payload_records",
            "truncated_records", "malformed_records", "rule", "severity", "verification",
            "title", "bus", "address", "endpoint", "occurrences",
            "explanation", "recommendation", "evidence", "limitations", "report_errors",
        ]
        try:
            with base.with_suffix(".csv").open("w", newline="", encoding="utf-8") as output:
                writer = csv.DictWriter(output, fieldnames=fields)
                writer.writeheader()
                for finding in result.findings or [None]:
                    writer.writerow({
                        "source": result.source, "capture_sha256": result.sha256,
                        "analyzed_at": result.analyzed_at, "scope": "Whole hub; target identity unverified",
                        **{key: getattr(result, key) for key in (
                            "packets", "payload_records_scanned", "payload_bytes_scanned",
                            "skipped_payload_records", "truncated_records", "malformed_records",
                        )},
                        **({key: getattr(finding, key) for key in (
                            "rule", "severity", "verification", "title", "bus", "address",
                            "endpoint", "occurrences", "explanation", "recommendation",
                        )} if finding else {
                            "verification": "NOT ASSESSED", "title": "No configured-rule matches; not a security pass",
                        }),
                        "evidence": readable_text(
                            [asdict(item) for item in finding.evidence] if finding else []
                        ),
                        "limitations": readable_text(result.limitations),
                        "report_errors": "\n".join(errors),
                    })
            paths["csv"] = str(base.with_suffix(".csv").resolve())
        except (OSError, csv.Error) as error:
            errors.append(f"CSV analysis report failed: {error}")
            logger(f"[ERROR] {errors[-1]}")
        for kind, path in paths.items():
            logger(f"[INFO] Packet analysis {kind.upper()} report: {path}")
        return paths, errors

    def export_suite(self, result, logger):
        """Save a new suite PDF/CSV pair, preserving evidence and outcomes."""
        paths = {}
        result["report_paths"] = paths
        rows = result["results"]
        try:
            base = self.reserve_pair()
        except OSError as error:
            self._suite_report_error(result, logger, "PDF/CSV", error)
            return paths
        try:
            self._suite_pdf(result, base.with_suffix(".pdf"))
            paths["pdf"] = str(base.with_suffix(".pdf").resolve())
        except Exception as error:
            self._suite_report_error(result, logger, "PDF", error)
            self.discard_report(base.with_suffix(".pdf"), logger)
        fields = [
            "run_id", "suite", "mode", "started", "finished", "overall_status",
            "device_name", "port", "vid", "pid", "serial",
            "profile", "status", "duration", "evidence", "details", "log",
            "observed_at", "observed_device", "driver_evidence", "report_errors",
            "descriptor_snapshot", "revalidation", "samples", "abbreviations",
        ]
        try:
            with base.with_suffix(".csv").open("w", newline="", encoding="utf-8") as output:
                writer = csv.DictWriter(output, fieldnames=fields)
                writer.writeheader()
                for row in rows:
                    writer.writerow({
                        **{key: result[key] for key in ("run_id", "suite", "mode", "started", "finished")},
                        "overall_status": result["status"],
                        "device_name": result["device"].get("name"),
                        **{key: result["device"].get(key) for key in ("port", "vid", "pid", "serial")},
                        **{key: row[key] for key in ("profile", "status", "duration", "evidence")},
                        "details": readable_text(row["details"]),
                        "log": readable_text(row["log"]),
                        **{key: readable_text(row.get(key, "")) for key in (
                            "observed_at", "observed_device", "driver_evidence"
                        )},
                        "descriptor_snapshot": readable_text(readable_snapshot(row.get("descriptor_snapshot", ""))),
                        "report_errors": "\n".join(result["report_errors"]),
                        "revalidation": readable_text(result.get("validation", {})),
                        "samples": readable_text(row.get("samples", [])),
                        "abbreviations": "\n".join(f"{key}: {value}" for key, value in ABBREVIATIONS),
                    })
            paths["csv"] = str(base.with_suffix(".csv").resolve())
        except (OSError, csv.Error) as error:
            self._suite_report_error(result, logger, "CSV", error)
        finally:
            if "csv" not in paths:
                self.discard_report(base.with_suffix(".csv"), logger)
        for kind, path in paths.items():
            logger(f"[INFO] Combined suite {kind.upper()} report: {path}")
        return paths

    @staticmethod
    def _suite_pdf(result, path):
        """Lead with the outcome and required actions; keep full evidence and logs after them."""
        rows = result["results"]
        title = f"{result.get('suite', 'USB Device Suite')} Report"
        pdf = PdfReport()

        def outcome(status):
            return pdf.cell(status, "White" if status in RESULT_COLORS else "Bold")

        def outcome_colors(first_row, statuses):
            return [
                ("BACKGROUND", (1, index), (1, index), RESULT_COLORS[status])
                for index, status in enumerate(statuses, first_row) if status in RESULT_COLORS
            ]

        pdf.text(title, "Title")
        status = result["status"]
        pdf.banner(
            f"Overall result: {status}",
            OVERALL_MEANINGS.get(status, "Review the detailed evidence."),
            RESULT_COLORS.get(status, RESULT_COLORS["CANCELLED"]),
        )
        for error in result["report_errors"]:
            pdf.text(f"REPORT ERROR: {error}", "Bold")

        pdf.heading("Summary")
        device = result["device"]
        pdf.table([
            [pdf.cell(left, "Bold"), pdf.cell(left_value), pdf.cell(right, "Bold"), pdf.cell(right_value)]
            for left, left_value, right, right_value in (
                ("Device", device.get("name", "Not available"), "Total checks", len(rows)),
                ("Run ID", result["run_id"], "Test mode", result["mode"]),
                ("Started", result["started"].replace("T", " "),
                 "Finished", result["finished"].replace("T", " ")),
                ("VID / PID", f"{device.get('vid', 'N/A')} / {device.get('pid', 'N/A')}",
                 "Tool version", f"v{RELEASE_VERSION}"),
            )
        ], (0.13, 0.41, 0.16, 0.30), [
            ("BACKGROUND", (0, 0), (0, -1), LABEL_COLOR), ("BACKGROUND", (2, 0), (2, -1), LABEL_COLOR),
        ], header=False)

        statuses = ("PASS", "FAIL", "BLOCKED", "SKIPPED")
        counts = Counter(row["status"] for row in rows)
        other = sum(count for name, count in counts.items() if name not in statuses)
        pdf.table([
            [pdf.cell(name, "White") for name in (*statuses, "OTHER")],
            [pdf.cell(count, "Bold") for count in (*(counts[name] for name in statuses), other)],
        ], (0.2,) * 5, [
            ("BACKGROUND", (index, 0), (index, 0), RESULT_COLORS[name]) for index, name in enumerate(statuses)
        ])
        if other:
            pdf.text("Other includes errors, cancelled checks and any other outcomes.")

        pdf.heading("Checks at a glance")
        sampled = any(row.get("sample_count", 1) > 1 for row in rows)
        pdf.table(
            [[pdf.cell(name, "White") for name in (
                "Check", "Outcome", "What it means", "Samples" if sampled else "Seconds")]] +
            [[
                pdf.cell(row["profile"]), outcome(row["status"]),
                pdf.cell(RESULT_MEANINGS.get(row["status"], "Review the detailed evidence.")),
                pdf.cell(row.get("sample_count", 1) if sampled else row["duration"]),
            ] for row in rows],
            (0.38, 0.16, 0.34, 0.12), outcome_colors(1, [row["status"] for row in rows]),
        )

        pdf.heading("Action required")
        actions = [row for row in rows if row["status"] in RESULT_ACTIONS]
        if actions:
            cells = [[pdf.cell(name, "White") for name in ("Check", "Outcome", "Reason and next step")]]
            for row in actions:
                content = []
                for label, reason in action_reasons(row).items():
                    if len(reason) > 400:
                        reason = f"{reason[:400]}... (full text in Detailed evidence)"
                    content.append(pdf.cell(f"{label}: {reason}"))
                content.append(pdf.cell(f"Next step: {RESULT_ACTIONS[row['status']]}", "Bold"))
                cells.append([pdf.cell(row["profile"]), outcome(row["status"]), content])
            pdf.table(cells, (0.24, 0.16, 0.60), outcome_colors(1, [row["status"] for row in actions]))
        else:
            pdf.text(
                "No failed, blocked, error or cancelled checks were recorded. "
                "Review all outcomes and limitations."
            )
        pdf.text(
            "USB/OS observations alone do not verify device commands, measurements or protocol "
            "correctness. Unavailable evidence remains BLOCKED."
        )

        pdf.heading("Device details")
        pdf.facts(device)

        pdf.heading("Detailed evidence")
        if "validation" in result:
            pdf.heading("Revalidation schedule and coverage", 3)
            pdf.facts(result["validation"])
        for row in rows:
            pdf.heading(f"{row['profile']} - {row['status']}", 3)
            facts = {"Evidence": row["evidence"], "Active check time": f"{row['duration']} s"}
            if "observed_at" in row:
                facts["Observed at"] = row["observed_at"]
            observed = row.get("observed_device")
            changes = {key: value for key, value in (observed or {}).items() if device.get(key) != value}
            if changes:
                facts["Observed identity differences from selected device"] = changes
            else:
                facts["Observed identity"] = (
                    "Matches the device details above." if observed
                    else "No separate live identity snapshot was recorded for this check."
                )
            pdf.facts(facts)
            for key, label in (("driver_evidence", "Driver evidence"), ("descriptor_snapshot", "Descriptor snapshot")):
                if row.get(key):
                    pdf.text(label, "Bold")
                    pdf.facts(readable_snapshot(row[key]) if key == "descriptor_snapshot" else row[key])
            if row.get("samples"):
                pdf.heading("Revalidation samples", 3)
                for index, sample in enumerate(row["samples"], 1):
                    pdf.facts({
                        "Sample": index, "Observed at": sample.get("observed_at", "Not recorded"),
                        "Status": sample["status"], "Evidence": sample["evidence"],
                        "Details": sample["details"],
                    })
            for detail in row["details"]:
                pdf.lines(detail)

        logged = []
        for row in rows:
            unique = dict.fromkeys(line for sample in row.get("samples") or [row] for line in sample["log"])
            lines = [line for line in unique if line.strip("- ")]
            if lines:
                logged.append((row["profile"], lines))
        if logged:
            pdf.heading("Diagnostic log appendix (duplicate lines omitted)")
            for profile, lines in logged:
                pdf.heading(profile, 3)
                for line in lines:
                    pdf.lines(line, "Log")

        pdf.heading("Appendix: result meanings")
        pdf.facts(RESULT_MEANINGS)
        pdf.text("PASS applies only to the stated check; it does not establish firmware security.")
        pdf.abbreviations()
        pdf.save(path, title, f"Confidential test evidence | Run ID {result['run_id']}")

    @staticmethod
    def _suite_report_error(result, logger, kind, error):
        message = f"{kind} report failed: {error}"
        result["report_errors"].append(message)
        result["status"] = "ERROR"
        logger(f"[ERROR] {message}")

    def export_csv(
        self,
        device,
        profile,
        result,
        base
    ):
        filename = str(base.with_suffix(".csv"))

        with open(
            filename,
            "w",
            newline="",
            encoding="utf-8"
        ) as file:

            writer = csv.writer(file)

            writer.writerow([
                "Timestamp",
                "Device Name",
                "VID",
                "PID",
                "USB Class",
                "Port",
                "Status",
                "Profile",
                "Result",
                "Passed",
                "Total"
            ])

            writer.writerow([
                datetime.now().strftime(
                    "%Y-%m-%d %H:%M:%S"
                ),
                device.get("name", "Unknown"),
                device.get("vid", "N/A"),
                device.get("pid", "N/A"),
                device.get("usb_class", "Unknown"),
                device.get("port", "N/A"),
                device.get("status", "Unknown"),
                profile,
                result.get("status", "UNKNOWN"),
                result.get("passed", 0),
                result.get("total", 0)
            ])

        return filename

    def export_pdf(
        self,
        device,
        profile,
        result,
        base
    ):
        filename = str(base.with_suffix(".pdf"))

        doc = SimpleDocTemplate(
            filename
        )

        styles = getSampleStyleSheet()

        story = []

        #
        # Header
        #

        story.append(
            Paragraph(
                "USB VALIDATION TEST REPORT",
                styles["Title"]
            )
        )

        story.append(
            Spacer(1, 20)
        )

        #
        # Test Information
        #

        story.append(
            Paragraph(
                "Summary",
                styles["Heading2"]
            )
        )

        story.append(
            Paragraph(
                f"<b>Timestamp:</b> "
                f"{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
                styles["Normal"]
            )
        )

        story.append(
            Paragraph(
                f"<b>Profile:</b> {profile}",
                styles["Normal"]
            )
        )

        story.append(
            Paragraph(
                f"<b>Result:</b> "
                f"{escape(str(result.get('status', 'UNKNOWN')))}",
                styles["Normal"]
            )
        )

        for label, value in (
            ("Device", device.get("name", "Unknown")),
            ("Passed checks", result.get("passed", "Not reported")),
            ("Total checks", result.get("total", "Not reported")),
        ):
            story.append(Paragraph(f"<b>{label}:</b> {escape(str(value))}", styles["Normal"]))

        story.append(
            Spacer(1, 15)
        )

        story.append(Paragraph("Action required", styles["Heading2"]))
        action = RESULT_ACTIONS.get(result.get("status"))
        if action is None:
            action = "Review the result, detailed evidence and limitations."
        story.append(Paragraph(escape(action), styles["Normal"]))
        story.append(Spacer(1, 15))

        #
        # Device Information
        #

        story.append(
            Paragraph(
                "Device details",
                styles["Heading2"]
            )
        )

        story.append(
            Paragraph(
                f"Device Name : "
                f"{device.get('name', 'Unknown')}",
                styles["Normal"]
            )
        )

        story.append(
            Paragraph(
                f"VID : "
                f"{device.get('vid', 'N/A')}",
                styles["Normal"]
            )
        )

        story.append(
            Paragraph(
                f"PID : "
                f"{device.get('pid', 'N/A')}",
                styles["Normal"]
            )
        )

        story.append(
            Paragraph(
                f"USB Class : "
                f"{device.get('usb_class', 'Unknown')}",
                styles["Normal"]
            )
        )

        story.append(
            Paragraph(
                f"Port : "
                f"{device.get('port', 'N/A')}",
                styles["Normal"]
            )
        )

        story.append(
            Paragraph(
                f"Status : "
                f"{device.get('status', 'Unknown')}",
                styles["Normal"]
            )
        )

        story.append(
            Spacer(1, 15)
        )

        #
        # Validation Details
        #

        story.append(
            Paragraph(
                "Detailed evidence",
                styles["Heading2"]
            )
        )

        details = result.get(
            "details",
            []
        )

        if details:

            for item in details:

                story.append(
                    Paragraph(
                        escape(str(item)),
                        styles["Normal"],
                        bulletText="-",
                    )
                )

        else:

            story.append(
                Paragraph(
                    "No validation details available.",
                    styles["Normal"]
                )
            )

        story.append(
            Spacer(1, 20)
        )

        story.append(
            Paragraph(
                "Limitations",
                styles["Heading2"]
            )
        )

        story.append(
            Paragraph(
                "A PASS applies only to the checks performed; it does not establish "
                "device-protocol acceptance or firmware security.",
                styles["Normal"]
            )
        )

        story.append(
            Spacer(1, 20)
        )

        # story.append(
        #     Paragraph(
        #         "Generated By USB Validation & Security Testing Console",
        #         styles["Italic"]
        #     )
        #)

        doc.build(
            story
        )

        return filename