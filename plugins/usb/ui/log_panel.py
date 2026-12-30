import re

from PySide6.QtGui import QColor, QTextCharFormat, QTextCursor
from PySide6.QtWidgets import (
    QGroupBox,
    QVBoxLayout,
    QHBoxLayout,
    QTextEdit,
    QPushButton
)

from core.theme import LOG_COLORS


class LogPanel(QGroupBox):

    def __init__(self):

        super().__init__("Live Event Log")

        layout = QVBoxLayout()

        self.logs = QTextEdit()
        self.logs.setMinimumHeight(150)
        self.logs.setReadOnly(True)
        self.logs.setStyleSheet("""
            background-color: #000000;
            color: #FFFFFF;
            border: 1px solid #D7E0E9;
        """)

        layout.addWidget(self.logs)

        button_layout = QHBoxLayout()

        self.clear_btn = QPushButton("CLEAR LOGS")
        self.clear_btn.setToolTip("Clear all terminal logs")

        button_layout.addStretch()
        button_layout.addWidget(self.clear_btn)

        layout.addLayout(button_layout)

        self.setLayout(layout)

        self.clear_btn.clicked.connect(self.clear_logs)

    def log(self, message):
        # A separate cursor leaves the user's selection and scroll position alone.
        match = re.match(r"\[(\w+)\]", message)
        text_format = QTextCharFormat()
        text_format.setForeground(QColor(LOG_COLORS.get(match[1] if match else "", "#FFFFFF")))
        scroll = self.logs.verticalScrollBar()
        follow = scroll.value() == scroll.maximum()
        cursor = QTextCursor(self.logs.document())
        cursor.movePosition(QTextCursor.MoveOperation.End)
        if not self.logs.document().isEmpty():
            cursor.insertBlock()
        cursor.insertText(message, text_format)
        if follow:
            scroll.setValue(scroll.maximum())

    def clear_logs(self):
        self.logs.clear()