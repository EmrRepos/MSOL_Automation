import csv
import os
from datetime import datetime
from pathlib import Path

from PySide6.QtCore import QTimer
from PySide6.QtWidgets import (
    QAbstractItemView, QComboBox, QGroupBox, QHBoxLayout, QHeaderView, QLabel, QLineEdit,
    QMessageBox, QPushButton, QTableWidget, QTableWidgetItem, QVBoxLayout,
)

from core.report_paths import REPORT_DIR
from core.theme import STATUS_COLORS
from ui.status_item import style_status_item

ALL_TYPES = "All types"
ALL_RESULTS = "All results"
COLUMNS = ("FILE NAME", "TYPE", "RESULT", "TEST", "DEVICE", "MODIFIED", "SIZE (KB)")
RESULT_COLUMN = 2


def report_metadata(path):
    """Return (result, test, device) from the first row of a report CSV, or dashes."""
    unknown = ("-", "-", "-")
    try:
        with open(path, newline="", encoding="utf-8") as source:
            row = next(csv.DictReader(source), None)
    except (OSError, csv.Error, ValueError):
        return unknown
    if not row:
        return unknown
    if "capture_sha256" in row:
        return row.get("verification") or "-", "USB packet analysis", "Whole hub"
    return tuple(row.get(key) or "-" for key in ("overall_status", "suite", "device_name"))


class ReportCenter(QGroupBox):
    def __init__(self):
        super().__init__("REPORT CENTER")
        self.reports_dir = os.path.abspath(REPORT_DIR)
        self._snapshot = None
        self._metadata = {}
        self.setWindowTitle("USB Report Center")
        self.resize(1150, 650)
        self.setMinimumSize(800, 420)

        layout = QVBoxLayout(self)
        self.info = QLabel("PDF first, then CSV; newest reports appear first in each group.")
        self.info.setWordWrap(True)
        layout.addWidget(self.info)

        filters = QHBoxLayout()
        self.search = QLineEdit()
        self.search.setPlaceholderText("Search file name, test or device")
        self.search.setClearButtonEnabled(True)
        self.type_filter = QComboBox()
        self.type_filter.addItems([ALL_TYPES, "PDF", "CSV"])
        self.result_filter = QComboBox()
        self.result_filter.addItems([ALL_RESULTS, *STATUS_COLORS, "Other"])
        self.search.textChanged.connect(self.apply_filters)
        self.type_filter.currentTextChanged.connect(self.apply_filters)
        self.result_filter.currentTextChanged.connect(self.apply_filters)
        filters.addWidget(self.search, 1)
        filters.addWidget(self.type_filter)
        filters.addWidget(self.result_filter)
        layout.addLayout(filters)

        self.table = QTableWidget(0, len(COLUMNS))
        self.table.setHorizontalHeaderLabels(COLUMNS)
        header = self.table.horizontalHeader()
        for column, width in enumerate((230, 60, 120, 200, 220, 150, 90)):
            self.table.setColumnWidth(column, width)
        header.setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        self.table.cellDoubleClicked.connect(lambda *_: self.open_report())
        self.table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SingleSelection)
        self.table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.table.setAlternatingRowColors(True)
        self.table.itemSelectionChanged.connect(self.update_buttons)
        layout.addWidget(self.table)
        self.count_label = QLabel()
        layout.addWidget(self.count_label)

        buttons = QHBoxLayout()
        self.refresh_btn = QPushButton("REFRESH")
        self.open_btn = QPushButton("OPEN REPORT")
        self.folder_btn = QPushButton("OPEN FOLDER")
        self.delete_btn = QPushButton("DELETE REPORT")
        self.refresh_btn.clicked.connect(self.load_reports)
        self.open_btn.clicked.connect(self.open_report)
        self.folder_btn.clicked.connect(self.open_folder)
        self.delete_btn.clicked.connect(self.delete_report)
        for button in (self.refresh_btn, self.open_btn, self.folder_btn, self.delete_btn):
            buttons.addWidget(button)
        layout.addLayout(buttons)
        self.timer = QTimer(self)
        self.timer.setInterval(1000)
        self.timer.timeout.connect(self.load_reports)
        self.update_buttons()
        self.load_reports()

    def showEvent(self, event):
        if self.load_reports():
            self.timer.start()
        super().showEvent(event)

    def hideEvent(self, event):
        self.timer.stop()
        super().hideEvent(event)

    def update_buttons(self):
        selected = self.selected_path() is not None
        self.open_btn.setEnabled(selected)
        self.delete_btn.setEnabled(selected)

    def load_reports(self):
        try:
            os.makedirs(self.reports_dir, exist_ok=True)
            reports = []
            with os.scandir(self.reports_dir) as entries:
                for entry in entries:
                    suffix = Path(entry.name).suffix.lower()
                    if suffix not in (".pdf", ".csv"):
                        continue
                    try:
                        if not entry.is_file(follow_symlinks=False):
                            continue
                        stat = entry.stat(follow_symlinks=False)
                    except FileNotFoundError:
                        continue
                    reports.append((entry.name, suffix, stat.st_mtime_ns, stat.st_size))
        except OSError as error:
            self.timer.stop()
            QMessageBox.warning(self, "Report Center", f"Cannot load reports: {error}")
            return False

        if self.isVisible() and not self.timer.isActive():
            self.timer.start()
        reports.sort(key=lambda item: (item[1] != ".pdf", -item[2], item[0].casefold()))
        if reports == self._snapshot:
            return True
        selected = self.selected_path()
        self._snapshot = reports
        # Each PDF is described by the CSV saved with it under the same name.
        previous, self._metadata = self._metadata, {}
        by_stem = {}
        for name, suffix, modified, size in reports:
            if suffix == ".csv":
                key = (self.reports_dir, name, modified, size)
                self._metadata[key] = previous.get(key) or report_metadata(Path(self.reports_dir) / name)
                by_stem[Path(name).stem] = self._metadata[key]
        self.table.clearSelection()
        self.table.setRowCount(len(reports))
        for row, (name, suffix, modified, size) in enumerate(reports):
            values = (
                name, suffix[1:].upper(), *by_stem.get(Path(name).stem, ("-", "-", "-")),
                datetime.fromtimestamp(modified / 1_000_000_000).strftime("%Y-%m-%d %H:%M:%S"),
                f"{size / 1024:.2f}",
            )
            for column, value in enumerate(values):
                item = QTableWidgetItem(value)
                item.setToolTip(value)
                if column == RESULT_COLUMN:
                    style_status_item(item)
                self.table.setItem(row, column, item)
            if selected is not None and selected.name == name:
                self.table.selectRow(row)
        self.apply_filters()
        return True

    def apply_filters(self):
        words = self.search.text().casefold().split()
        kind = self.type_filter.currentText()
        result = self.result_filter.currentText()
        selected = self.table.selectionModel().selectedRows()
        total = self.table.rowCount()
        shown = 0
        for row in range(total):
            cells = [self.table.item(row, column).text() for column in range(5)]
            searchable = " ".join((cells[0], cells[3], cells[4])).casefold()
            visible = (
                all(word in searchable for word in words)
                and kind in (ALL_TYPES, cells[1])
                and (result in (ALL_RESULTS, cells[RESULT_COLUMN])
                     or (result == "Other" and cells[RESULT_COLUMN] not in STATUS_COLORS))
            )
            self.table.setRowHidden(row, not visible)
            shown += visible
        # Never leave a hidden report selected: Open and Delete act on the selection.
        if selected and self.table.isRowHidden(selected[0].row()):
            self.table.clearSelection()
        if not total:
            self.count_label.setText("No reports yet. Reports appear here after a test finishes.")
        elif not shown:
            self.count_label.setText(f"No matches among {total} reports. Clear the search or filters.")
        else:
            self.count_label.setText(f"Showing {shown} of {total} reports")
        self.update_buttons()

    def selected_path(self):
        rows = self.table.selectionModel().selectedRows()
        item = self.table.item(rows[0].row(), 0) if rows else None
        return Path(self.reports_dir) / item.text() if item is not None else None

    def open_report(self):
        path = self.selected_path()
        if path is None:
            QMessageBox.warning(self, "Report Center", "Select a report to open.")
            return
        try:
            if not path.is_file():
                raise FileNotFoundError(f"Report no longer exists: {path.name}")
            os.startfile(str(path))
        except OSError as error:
            QMessageBox.warning(self, "Report Center", f"Cannot open report: {error}")

    def open_folder(self):
        try:
            os.startfile(self.reports_dir)
        except OSError as error:
            QMessageBox.warning(self, "Report Center", f"Cannot open report folder: {error}")

    def delete_report(self):
        path = self.selected_path()
        if path is None:
            QMessageBox.warning(self, "Report Center", "Select a report to delete.")
            return
        try:
            before = path.stat(follow_symlinks=False)
        except OSError as error:
            QMessageBox.warning(self, "Report Center", f"Cannot access report: {error}")
            self.load_reports()
            return
        answer = QMessageBox.question(
            self, "Delete report?",
            f"Permanently delete {path.name}?\nOnly this file will be deleted.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if answer != QMessageBox.StandardButton.Yes:
            return
        try:
            after = path.stat(follow_symlinks=False)
            if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns) != (
                after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns
            ):
                raise OSError("The report changed while confirmation was open; select it again.")
            path.unlink()
        except OSError as error:
            QMessageBox.warning(self, "Report Center", f"Cannot delete report: {error}")
        self.load_reports()
