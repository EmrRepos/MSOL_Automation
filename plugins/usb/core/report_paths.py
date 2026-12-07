"""Default location for USB reports, relative to the working directory."""

import os
from datetime import datetime
from pathlib import Path

REPORT_DIR = Path("reports") / "usb"


def report_base_candidates():
    stem = f"USB_Report_{datetime.now():%Y-%m-%d}"
    yield REPORT_DIR / stem
    number = 2
    while True:
        yield REPORT_DIR / f"{stem}_{number}"
        number += 1


def suggest_report_base():
    for base in report_base_candidates():
        if not any(base.with_suffix(suffix).exists() for suffix in (".pdf", ".csv")):
            return base


def reserve_report_pair():
    for base in report_base_candidates():
        reserved = []
        try:
            for suffix in (".pdf", ".csv"):
                path = base.with_suffix(suffix)
                descriptor = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o666)
                reserved.append(path)
                os.close(descriptor)
        except FileExistsError:
            for path in reserved:
                path.unlink()
            continue
        except OSError:
            for path in reserved:
                path.unlink()
            raise
        return base
