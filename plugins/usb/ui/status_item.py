from PySide6.QtCore import Qt
from PySide6.QtGui import QColor

from core.theme import STATUS_COLORS


def style_status_item(item):
    """Color a table cell whose text is a known outcome; leave other text unchanged."""
    color = STATUS_COLORS.get(item.text())
    if color is None:
        return
    item.setBackground(QColor(color))
    item.setForeground(QColor("white"))
    item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
    font = item.font()
    font.setBold(True)
    item.setFont(font)
