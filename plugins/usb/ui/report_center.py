import os
from datetime import datetime
from pathlib import Path

from PySide6.QtCore import QTimer
from PySide6.QtWidgets import (
    QAbstractItemView, QGroupBox, QHBoxLayout, QHeaderView, QLabel, QMessageBox,
    QPushButton, QTableWidget, QTableWidgetItem, QVBoxLayout,
)

from core.report_paths import REPORT_DIR


class ReportCenter(QGroupBox):
    def __init__(self):
        super().__init__("REPORT CENTER")
        self.reports_dir = os.path.abspath(REPORT_DIR)
        self._snapshot = None

        layout = QVBoxLayout(self)
        self.info = QLabel("PDF first, then CSV; newest reports appear first in each group.")
        self.info.setWordWrap(True)
        layout.addWidget(self.info)

        self.table = QTableWidget(0, 4)
        self.table.setHorizontalHeaderLabels(["FILE NAME", "TYPE", "MODIFIED", "SIZE (KB)"])
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SingleSelection)
        self.table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.table.setAlternatingRowColors(True)
        self.table.itemSelectionChanged.connect(self.update_buttons)
        layout.addWidget(self.table)

        buttons = QHBoxLayout()
        self.refresh_btn = QPushButton("REFRESH")
        self.open_btn = QPushButton("OPEN REPORT")
        self.delete_btn = QPushButton("DELETE REPORT")
        self.refresh_btn.clicked.connect(self.load_reports)
        self.open_btn.clicked.connect(self.open_report)
        self.delete_btn.clicked.connect(self.delete_report)
        for button in (self.refresh_btn, self.open_btn, self.delete_btn):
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
        self.table.clearSelection()
        self.table.setRowCount(len(reports))
        for row, (name, suffix, modified, size) in enumerate(reports):
            values = (
                name, suffix[1:].upper(),
                datetime.fromtimestamp(modified / 1_000_000_000).strftime("%Y-%m-%d %H:%M:%S"),
                f"{size / 1024:.2f}",
            )
            for column, value in enumerate(values):
                self.table.setItem(row, column, QTableWidgetItem(value))
            if selected is not None and selected.name == name:
                self.table.selectRow(row)
        self.update_buttons()
        return True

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
