"""Scanner presentation components built on Angerona's Qt theme and progress ring."""
from __future__ import annotations

from math import cos, pi, sin

from PySide6.QtCore import QPointF, QRectF, Qt, Signal
from PySide6.QtGui import QColor, QFont, QIcon, QPainter, QPainterPath, QPen, QPixmap, QRadialGradient
from PySide6.QtWidgets import QFrame, QLabel, QPushButton, QSizePolicy, QVBoxLayout, QWidget

from .themeui import (THEMES, ProgressRing, bind_hover, build_qss, color_for_pct, interaction_qss)

ACCENT = "#59dcfb"
STATE_COLORS = {"waiting": "#92a6b9", "running": "#59dcfb", "clear": "#58dfa5",
                "unavailable": "#8293a5", "review": "#ff787f", "error": "#ff787f",
                "limited": "#ffbe79", "cancelled": "#ffbe79"}
STATE_NAMES = {"waiting": "Ready", "running": "Scanning", "clear": "Complete", "unavailable": "Windows only",
               "review": "Review", "error": "Failed", "limited": "Limited", "cancelled": "Cancelled"}

STROKES = {
    "shield": [[(12, 2), (20, 5), (20, 11), (17, 17), (12, 21), (7, 17), (4, 11), (4, 5), (12, 2)],
               [(8, 11), (11, 14), (16, 8)]],
    "radar": [[(12, 12), (20, 4)], [(12, 3), (8, 4), (4, 8), (3, 12), (4, 16), (8, 20), (12, 21),
               (16, 20), (20, 16), (21, 12)], [(12, 7), (8, 9), (7, 12), (9, 16), (12, 17), (16, 15), (17, 12)]],
    "cpu": [[(6, 6), (18, 6), (18, 18), (6, 18), (6, 6)], [(10, 10), (14, 10), (14, 14), (10, 14), (10, 10)],
            *[[(x, y), (x+dx, y+dy)] for x, y, dx, dy in (
                (9, 3, 0, 3), (15, 3, 0, 3), (9, 18, 0, 3), (15, 18, 0, 3),
                (3, 9, 3, 0), (3, 15, 3, 0), (18, 9, 3, 0), (18, 15, 3, 0))]],
    "windows": [[(3, 5), (21, 2), (21, 22), (3, 19), (3, 5)], [(11, 4), (11, 20)], [(3, 12), (21, 12)]],
    "lock": [[(5, 10), (19, 10), (19, 21), (5, 21), (5, 10)], [(8, 10), (8, 6), (10, 3), (14, 3),
             (16, 6), (16, 10)], [(12, 14), (12, 17)]],
    "layers": [[(3, 8), (12, 3), (21, 8), (12, 13), (3, 8)], [(3, 12), (12, 17), (21, 12)],
               [(3, 16), (12, 21), (21, 16)]],
    "network": [[(12, 3), (12, 12), (4, 12), (4, 17)], [ (12, 12), (20, 12), (20, 17)], [(12, 12), (12, 17)],
                [(2, 17), (6, 17), (6, 21), (2, 21), (2, 17)], [(10, 17), (14, 17), (14, 21), (10, 21), (10, 17)],
                [(18, 17), (22, 17), (22, 21), (18, 21), (18, 17)]],
    "box": [[(4, 7), (12, 3), (20, 7), (20, 17), (12, 21), (4, 17), (4, 7), (12, 11), (20, 7)], [(12, 11), (12, 21)]],
    "message": [[(4, 4), (20, 4), (20, 16), (11, 16), (5, 21), (5, 16), (4, 16), (4, 4)], [(8, 8), (16, 8)],
                [(8, 12), (14, 12)]],
    "arrow": [[(9, 6), (15, 12), (9, 18)]],
    "play": [[(8, 5), (19, 12), (8, 19), (8, 5)]],
    "stop": [[(6, 6), (18, 6), (18, 18), (6, 18), (6, 6)]],
    "plus": [[(12, 5), (12, 19)], [(5, 12), (19, 12)]],
    "update": [[(20, 10), (18, 6), (15, 4), (10, 4), (6, 6), (4, 10)], [(19, 4), (20, 10), (14, 10)],
               [(4, 14), (6, 18), (9, 20), (14, 20), (18, 18), (20, 14)], [(5, 20), (4, 14), (10, 14)]],
}


def paint_icon(painter, name, color, rect, width=1.5):
    painter.save()
    painter.translate(rect.x(), rect.y())
    painter.scale(rect.width() / 24, rect.height() / 24)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing)
    painter.setBrush(Qt.BrushStyle.NoBrush)
    painter.setPen(QPen(QColor(color), width, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap,
                        Qt.PenJoinStyle.RoundJoin))
    for points in STROKES[name]:
        path = QPainterPath(QPointF(*points[0]))
        for point in points[1:]:
            path.lineTo(QPointF(*point))
        painter.drawPath(path)
    painter.restore()


def icon(name, color=ACCENT):
    pixmap = QPixmap(48, 48)
    pixmap.fill(Qt.GlobalColor.transparent)
    painter = QPainter(pixmap)
    paint_icon(painter, name, color, QRectF(0, 0, 48, 48))
    painter.end()
    return QIcon(pixmap)


def label(text="", role=None, wrap=False):
    widget = QLabel()
    widget.setTextFormat(Qt.TextFormat.PlainText)
    widget.setText(text)
    widget.setWordWrap(wrap)
    if role:
        widget.setObjectName(role)
    return widget


BUTTON_DETAILS = {
    "Scan Center": "Run local scans and see each scanner’s current task, progress, and outcome.",
    "Tools & updates": "Manage added scanner tools, review updates, and clean temporary data.",
    "Signal": "Connect a linked signal-cli account and exchange text messages.",
    "Add tool / scan": "Check a curated scanner or custom GitHub release, then download the verified asset.",
    "Run Scan": "Start all available local scanners in parallel using this computer’s permissions.",
    "Stop scan": "Request cancellation of running scanners and their owned processes.",
    "Review findings": "Review findings across completed scanners, including the reporting tool and available evidence.",
    "Open Angerona": "Open the installed Angerona security suite.",
    "View activity": "Read the current session’s scanner, update, and response activity.",
    "Check for updates": "Check GitHub for new releases of the bundled and installed scanners.",
    "Remove selected pack": "Deactivate the selected GitHub scanner pack or curated scanner.",
    "Open selected release": "Open the selected tool’s GitHub release notes in your browser.",
    "Clean temporary files": "Remove stale scanner workspaces and unfinished downloads, and clear session activity.",
    "Check GitHub": "Fetch release metadata, the published SHA-256 digest, and platform compatibility.",
    "Download & install": "Download and verify the release you just checked before activating it.",
    "Open official download": "Open the publisher’s ClamAV release page for platform installation.",
    "View release": "Open the previewed GitHub release in your browser.",
    "Kill process": "Force-stop this process after verifying its PID, creation time, executable and owner.",
    "Block miner": "Stop this confirmed target and watch for its exact executable during this session.",
    "Isolate file": "Move the selected, revalidated file into private quarantine.",
    "Delete file": "Permanently remove the selected file after its identity is revalidated.",
    "File tree": "Show the selected finding’s full location and its parent directories.",
    "Suggest patch": "Show vendor update and remediation guidance for this type of finding.",
    "Ask AI": "Ask a local Ollama model for triage and patch guidance using a redacted category.",
    "Kill / remove all…": "Choose a bulk operation for verified processes or files in this review.",
    "Copy full location": "Copy the exact suspect location to the clipboard.",
    "Open containing folder": "Open the parent folder in your file manager.",
    "Browse": "Select the installed signal-cli program on this computer.",
    "Connect": "Start a local Signal session for the account entered above.",
    "Disconnect": "Close the current Signal connection.",
    "Insert last scan summary": "Insert a redacted scan summary into the message draft.",
    "Send message": "Send the composed message to the entered Signal recipient.",
    "Close": "Close this window.",
    "Cancel": "Close this choice without applying an action.",
}


def button(text, glyph=None, *, primary=False):
    widget = QPushButton(text)
    widget.setCursor(Qt.CursorShape.PointingHandCursor)
    if glyph:
        widget.setIcon(icon(glyph, "#081720" if primary else ACCENT))
    widget.setObjectName("MiniPrimary" if primary else "MiniButton")
    name = text.replace("&&", "&")
    return bind_hover(widget, BUTTON_DETAILS.get(name, name), accent=ACCENT)


def card(name="MiniCard"):
    widget = QFrame()
    widget.setObjectName(name)
    return widget


class Radar(QWidget):
    def __init__(self):
        super().__init__()
        self.setMinimumSize(150, 180)
        self.setSizePolicy(QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Expanding)
        self.ring = ProgressRing(parent=self, diameter=80, scope="scan session")
        self.ring.hide()

    def set_scan(self, fraction, busy, started):
        self.ring.setVisible(started)
        self.ring.set_fraction(fraction, busy)
        self.update()

    def resizeEvent(self, event):
        super().resizeEvent(event)
        self.ring.move((self.width() - self.ring.width()) // 2, (self.height() - self.ring.height()) // 2)

    def paintEvent(self, _event):
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        center = QPointF(self.width() / 2, self.height() / 2)
        radius = min(self.width() / 2 - 10, self.height() / 2 - 13, 116)
        glow = QRadialGradient(center, radius * 1.2)
        glow.setColorAt(0.0, QColor("#173d50"))
        glow.setColorAt(0.55, QColor(27, 104, 128, 54))
        glow.setColorAt(1.0, QColor(14, 57, 72, 0))
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(glow)
        painter.drawEllipse(center, radius * 1.2, radius * 1.2)
        painter.setBrush(Qt.BrushStyle.NoBrush)
        for ratio, tint in ((0.43, "#2b5970"), (0.65, "#20455b"), (0.84, "#254f65"), (1.0, "#244057")):
            painter.setPen(QPen(QColor(tint), 1))
            painter.drawEllipse(center, radius * ratio, radius * ratio)
        for tick in range(48):
            angle = 2 * pi * tick / 48
            x, y = cos(angle), sin(angle)
            painter.setPen(QPen(QColor("#417d94" if tick % 6 == 0 else "#243e52"), 1))
            painter.drawLine(center + QPointF(x * radius * 0.92, y * radius * 0.92),
                             center + QPointF(x * radius, y * radius))
        painter.setPen(QPen(QColor("#315e73"), 1, Qt.PenStyle.DotLine))
        for start, end in ((QPointF(-radius, 0), QPointF(radius, 0)),
                           (QPointF(0, -radius), QPointF(0, radius))):
            painter.drawLine(center + start, center + end)
        for angle, dist in ((-0.6, 0.83), (1.15, 0.65), (2.6, 0.83), (-2.23, 0.65)):
            point = center + QPointF(cos(angle) * radius * dist, sin(angle) * radius * dist)
            painter.setPen(Qt.PenStyle.NoPen)
            painter.setBrush(QColor("#3e8aa3"))
            painter.drawEllipse(point, 3.2, 3.2)
            painter.setBrush(QColor("#6bdef9"))
            painter.drawEllipse(point, 1.6, 1.6)
        if self.ring.isHidden():
            paint_icon(painter, "shield", "#77e8ff", QRectF(center.x()-24, center.y()-24, 48, 48), 1.3)


class Track(QWidget):
    def __init__(self):
        super().__init__()
        self.setFixedHeight(4)
        self.percent = 0

    def set_value(self, percent):
        self.percent = percent
        self.update()

    def paintEvent(self, _event):
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(QColor("#213448"))
        painter.drawRoundedRect(QRectF(self.rect()), 2, 2)
        if self.percent:
            painter.setBrush(color_for_pct(self.percent))
            painter.drawRoundedRect(QRectF(0, 0, self.width() * self.percent / 100, self.height()), 2, 2)


def stylesheet():
    p = THEMES["cyber"]
    return build_qss("cyber", ACCENT) + interaction_qss(ACCENT) + f"""
    * {{ font-family: 'Inter', 'Helvetica Neue', 'Segoe UI', sans-serif; font-size: 13px; }}
    QWidget#MiniWindow, QWidget#MiniPage, QScrollArea#MiniScroll {{ background: #0b131f; }}
    QWidget#MiniSidebar {{ background: #0e1826; border-right: 1px solid #203144; }}
    QLabel {{ background: transparent; color: {p['text']}; }}
    QLabel#Brand {{ color: #f1f7fc; font-size: 19px; font-weight: 750; letter-spacing: 2px; }}
    QLabel#BrandSub {{ color: #94a9bd; font-size: 10px; font-weight: 650; letter-spacing: 2px; }}
    QLabel#MiniPageTitle {{ color: #f4f8fc; font-size: 29px; font-weight: 760; }}
    QLabel#MiniSection {{ color: #eef5fa; font-size: 19px; font-weight: 730; }}
    QLabel#HeroTitle {{ color: #f1f8fd; font-size: 36px; font-weight: 750; }}
    QLabel#MiniMuted {{ color: #9aaec0; font-size: 13px; }}
    QLabel#MiniMeta {{ color: #91a7bd; font-size: 11px; }}
    QLabel#MiniSmall {{ color: #91a7bd; font-size: 10px; font-weight: 720; letter-spacing: 1px; }}
    QLabel#MiniCyan {{ color: #71def4; font-size: 11px; font-weight: 750; letter-spacing: 1px; }}
    QLabel#MiniTitle {{ color: #edf5fd; font-size: 15px; font-weight: 720; }}
    QLabel#MiniNumber {{ color: #e5f0fa; font-family: 'Menlo','Consolas',monospace; font-size: 17px; font-weight: 700; }}
    QLabel#MiniTask {{ color: #a4b7c9; font-size: 11px; }}
    QFrame#MiniCard {{ background: #111d2c; border: 1px solid #22354a; border-radius: 13px; }}
    QCheckBox#TripwireToggle {{ background: transparent; color: #e4eff9; spacing: 7px; font-weight: 650; }}
    QCheckBox#TripwireToggle::indicator {{ width: 14px; height: 14px; border-radius: 4px;
        border: 1px solid #91a7bd; background: #0a1522; }}
    QCheckBox#TripwireToggle::indicator:checked {{ border-color: #67dff4; background: #67dff4; }}
    QCheckBox#TripwireToggle:focus, QCheckBox#TripwireToggle:hover {{ color: #7fe8fc; }}
    QAbstractButton#MiniScanCard:hover QFrame#MiniCard,
    QAbstractButton#MiniScanCard:focus QFrame#MiniCard {{
      background: #14263a; border-color: #51b9d5;
    }}
    QFrame#MiniHero {{ background: qlineargradient(x1:0,y1:0,x2:1,y2:0.85, stop:0 #14283a,stop:0.57 #111f30,stop:1 #101b2b);
                        border: 1px solid #2b455c; border-radius: 17px; }}
    QFrame#MiniLine {{ background: #22354a; border: none; min-height: 1px; max-height: 1px; }}
    QPushButton#MiniButton, QPushButton#MiniPrimary {{
      min-height: 18px; border: 1px solid #30465b; border-radius: 8px;
      padding: 9px 13px; background: #132132; color: #dceaf6; font-weight: 680; }}
    QPushButton#MiniPrimary {{ background: #67dff4; border-color: #67dff4; color: #081720; padding: 10px 16px; }}
    QPushButton#MiniButton:hover, QPushButton#MiniButton:focus {{ border-color: #68c9e2; background: #193147; }}
    QPushButton#MiniPrimary:hover, QPushButton#MiniPrimary:focus {{ background: #a5edfc; border-color: #a5edfc; }}
    QPushButton#MiniButton:disabled, QPushButton#MiniPrimary:disabled {{ color:#708398; background:#152130; border-color:#243347; }}
    QPushButton#MiniNav {{ text-align:left; min-height: 19px; border: 1px solid transparent; color: #a2b7ca;
                           border-radius: 8px; padding: 10px 10px; background: transparent; font-weight: 650; }}
    QPushButton#MiniNav:hover, QPushButton#MiniNav:focus {{ border-color: #314c65; background: #142438; }}
    QPushButton#MiniNav:checked {{ color:#c7f0fa; background:#173144; border:1px solid #2a5266; }}
    QPushButton#MiniReveal {{ background: transparent; border:1px solid transparent; color:#acbdcf; padding:3px; border-radius:4px; }}
    QPushButton#MiniReveal:hover, QPushButton#MiniReveal:focus {{ color:#7fe8fc; border-color: #38546d; }}
    QPlainTextEdit, QLineEdit, QListWidget {{ background:#0c1725; color:#e4eff9; border:1px solid #2b4159; border-radius:8px; }}
    QListWidget {{ padding: 4px; }}
    QListWidget::item {{ padding: 9px; }}
    QLineEdit {{ min-height: 23px; padding: 6px 8px; }}
    QPlainTextEdit {{ padding: 6px; }}
    QPlainTextEdit#ScanTrace {{ background: #0a1522; border: 1px solid #213b51;
      border-radius: 8px; color: #8fd3e5; font-family: 'Menlo','Consolas',monospace;
      font-size: 10px; selection-background-color: #264f65; padding: 6px; }}
    QDialog, QMessageBox {{ background: #101c2a; }}
    QStatusBar {{ background: #0b131f; }}
    """
