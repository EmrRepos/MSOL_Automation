# Outcome colors shared by the results table and PDF reports. White text on each
# meets a 4.5:1 contrast ratio; always show the outcome text as well.
STATUS_COLORS = {
    "PASS": "#17643B",
    "FAIL": "#A02121",
    "BLOCKED": "#914500",
    "SKIPPED": "#3E5870",
    "ERROR": "#7A1F5C",
    "CANCELLED": "#4F5963",
}
# Lighter equivalents for text on the black event log.
LOG_COLORS = {
    "PASS": "#6FD49A",
    "FAIL": "#FF8A8A",
    "ERROR": "#F29AD6",
    "WARN": "#FFC45C",
    "BLOCKED": "#FFC45C",
    "CANCELLED": "#B8C2CC",
    "SKIPPED": "#A9C4DE",
}

LIGHT_THEME = """
QMainWindow, QDialog {
    background-color: #F4F7FA;
}

QWidget {
    color: #243247;
    font-family: "Segoe UI";
    font-size: 10pt;
}

QLabel {
    background: transparent;
}

QMenuBar {
    background-color: #F4F7FA;
    padding: 4px 6px;
    spacing: 6px;
}
QMenuBar::item {
    background-color: #E8EEF5;
    color: #243247;
    border: 1px solid #BAC7D4;
    border-radius: 5px;
    padding: 5px 14px;
    font-weight: bold;
}
QMenuBar::item:selected {
    background-color: #D8E5F2;
    border: 1px solid #1769AA;
}
QMenuBar::item:pressed {
    background-color: #C4D5E6;
}
QMenu {
    background-color: #FFFFFF;
    border: 1px solid #BAC7D4;
    padding: 4px;
}
QMenu::item {
    padding: 6px 24px 6px 12px;
}
QMenu::item:selected {
    background-color: #D8E5F2;
    color: #243247;
}

QGroupBox {
    background-color: #FFFFFF;
    border: 1px solid #D7E0E9;
    border-radius: 8px;
    margin-top: 12px;
    padding-top: 14px;
    font-size: 11pt;
    font-weight: bold;
}

QGroupBox::title {
    subcontrol-origin: margin;
    left: 10px;
    padding: 2px 6px;
    color: #243247;
}

QPushButton {
    background-color: #E8EEF5;
    color: #243247;
    font-weight: bold;
    border: 1px solid #CBD6E2;
    border-radius: 6px;
    min-height: 32px;
    padding: 2px 10px;
}

QPushButton:hover { background-color: #D8E5F2; }
QPushButton:pressed { background-color: #C4D5E6; }
QPushButton:focus { border: 2px solid #1769AA; }
QPushButton:disabled {
    background-color: #F0F2F4;
    color: #788493;
    border: 1px solid #DDE3E8;
}
QPushButton#StartButton { background-color: #18764A; color: white; border: 1px solid #18764A; }
QPushButton#StartButton:hover { background-color: #125C39; }
QPushButton#StartButton:disabled { background-color: #E3E9E6; color: #788493; border: 1px solid #DDE3E8; }
QPushButton#StopButton { background-color: #A83333; color: white; border: 1px solid #A83333; }
QPushButton#StopButton:hover { background-color: #852727; }
QPushButton#StopButton:disabled { background-color: #F0F2F4; color: #788493; border: 1px solid #DDE3E8; }

QComboBox, QLineEdit {
    background-color: white;
    border: 1px solid #BAC7D4;
    border-radius: 5px;
    padding: 5px;
}
QComboBox:focus, QLineEdit:focus { border: 2px solid #1769AA; }

QTableWidget {
    background-color: white;
    alternate-background-color: #F4F7FA;
    gridline-color: #D7E0E9;
}
QHeaderView::section {
    background-color: #E8EEF5;
    color: #243247;
    font-weight: bold;
    padding: 6px;
    border: 1px solid #D7E0E9;
}
QTextEdit {
    background-color: #FFFFFF;
    border: 1px solid #D7E0E9;
}
QProgressBar {
    border: 1px solid #BAC7D4;
    border-radius: 5px;
    text-align: center;
}
QProgressBar::chunk {
    background-color: #8DBCE3;
    border-radius: 4px;
}
QFrame#StatCard {
    background-color: white;
    border: 1px solid #D7E0E9;
    border-radius: 8px;
}
QLabel#CardTitle { color: #52657A; font-size: 9pt; }
QLabel#CardValue { color: #243247; font-size: 16pt; font-weight: bold; }
"""
