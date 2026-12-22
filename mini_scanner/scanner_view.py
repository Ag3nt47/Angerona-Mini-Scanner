"""The report menu that opens from a scanner card."""
from __future__ import annotations

from PySide6.QtCore import Qt, QUrl
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import (QApplication, QDialog, QFrame, QGridLayout, QHBoxLayout, QScrollArea,
                               QVBoxLayout, QWidget)

from .interface import STATE_COLORS, STATE_NAMES, button, card, icon, label
from .scanner_menus import BAD, GOOD, HELP_LINKS, NEUTRAL, WARN, menu_for
from .themeui import describe

TONE_COLORS = {GOOD: "#58dfa5", WARN: "#ffbe79", BAD: "#ff787f", NEUTRAL: "#8fa5ba"}
TONE_NAMES = {GOOD: "Good", WARN: "Needs attention", BAD: "Review", NEUTRAL: "Information"}


class ScannerDialog(QDialog):
    """One scanner's own report: its question, its answer and its evidence."""

    def __init__(self, owner, scanner, progress):
        super().__init__(owner)
        self.owner, self.scanner = owner, scanner
        self.menu = menu = menu_for(scanner, progress)
        self.review_requested = False
        self.setWindowTitle(scanner.name)
        self.resize(800, 700)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(18, 16, 18, 14)
        layout.setSpacing(9)

        top = QHBoxLayout()
        glyph = label()
        glyph.setPixmap(icon(scanner.icon).pixmap(26, 26))
        top.addWidget(glyph)
        top.addWidget(label(scanner.name, "MiniSection"), 1)
        state = progress.state if progress is not None else "waiting"
        chip = label(STATE_NAMES.get(state, state.capitalize()), "MiniMeta")
        chip.setStyleSheet(f"color: {STATE_COLORS.get(state, '#92a6b9')}; font-weight: 700;")
        describe(chip, f"{scanner.name} status · {STATE_NAMES.get(state, state)}.")
        top.addWidget(chip)
        layout.addLayout(top)

        layout.addWidget(label(menu.question.upper(), "MiniCyan"))
        self.headline = label(menu.headline, wrap=True)
        self.headline.setStyleSheet(f"color: {TONE_COLORS[menu.tone] if menu.tone != NEUTRAL else '#f1f8fd'};"
                                    " font-size: 23px; font-weight: 750;")
        self.headline.setAccessibleName(f"{menu.question} {menu.headline}")
        layout.addWidget(self.headline)
        if menu.summary:
            summary = label(menu.summary, "MiniMuted", wrap=True)
            summary.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            layout.addWidget(summary)

        scroll = QScrollArea()
        scroll.setObjectName("MiniScroll")
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        body = QWidget()
        body.setObjectName("MiniPage")
        body.setAttribute(Qt.WidgetAttribute.WA_StyledBackground)
        body.setStyleSheet("QWidget#MiniPage { background: #101c2a; }")
        scroll.setStyleSheet("QScrollArea#MiniScroll { background: #101c2a; }")
        self.sections = QVBoxLayout(body)
        self.sections.setContentsMargins(0, 2, 6, 2)
        self.sections.setSpacing(9)
        self.sections.addWidget(self._reveals(menu))
        for section in menu.sections:
            self.sections.addWidget(self._section(section))
        self.sections.addStretch()
        scroll.setWidget(body)
        layout.addWidget(scroll, 1)

        actions = QHBoxLayout()
        self.review = button(f"Review findings ({menu.findings})" if menu.findings else "Review findings", "arrow",
                             primary=bool(menu.findings))
        describe(self.review, f"Open {scanner.name}’s findings with their evidence and response actions.")
        self.review.setEnabled(bool(menu.findings))
        self.review.clicked.connect(self._review)
        actions.addWidget(self.review)
        copy = button("Copy report")
        describe(copy, "Copy this scanner’s report as plain text.")
        copy.clicked.connect(lambda: QApplication.clipboard().setText(menu.text()))
        actions.addWidget(copy)
        for name, address in menu.links:
            if (name, address) not in HELP_LINKS:
                continue
            link = button(name, "arrow")
            describe(link, f"Open {address} in your browser for confidential help from digital-security specialists.")
            link.clicked.connect(lambda _checked=False, target=address: QDesktopServices.openUrl(QUrl(target)))
            actions.addWidget(link)
        actions.addStretch()
        close = button("Close")
        close.clicked.connect(self.accept)
        actions.addWidget(close)
        layout.addLayout(actions)

    def _reveals(self, menu):
        panel = card()
        box = QVBoxLayout(panel)
        box.setContentsMargins(14, 11, 14, 12)
        box.setSpacing(5)
        box.addWidget(label("WHAT THIS SCANNER REVEALS", "MiniSmall"))
        for item in menu.reveals:
            box.addWidget(label("•  " + item, "MiniMuted", wrap=True))
        return panel

    def _section(self, section):
        panel = card()
        panel.setAccessibleName(section.title)
        box = QVBoxLayout(panel)
        box.setContentsMargins(14, 11, 14, 12)
        box.setSpacing(6)
        box.addWidget(label(section.title, "MiniTitle"))
        if section.note:
            box.addWidget(label(section.note, "MiniMeta", wrap=True))
        grid = QGridLayout()
        grid.setHorizontalSpacing(9)
        grid.setVerticalSpacing(7)
        grid.setColumnStretch(1, 5)
        grid.setColumnStretch(2, 6)
        for index, row in enumerate(section.rows):
            dot = label("●")
            dot.setStyleSheet(f"color: {TONE_COLORS[row.tone]}; font-size: 10px;")
            dot.setAccessibleName(TONE_NAMES[row.tone])
            grid.addWidget(dot, index, 0, Qt.AlignmentFlag.AlignTop)
            name = label(row.label, wrap=True)
            name.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            grid.addWidget(name, index, 1, 1, 1 if row.value else 2, Qt.AlignmentFlag.AlignTop)
            if row.value:
                value = label(row.value, "MiniMuted", wrap=True)
                value.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
                if row.strong and row.tone in {GOOD, BAD} and len(row.value) < 40:
                    value.setStyleSheet(f"color: {TONE_COLORS[row.tone]}; font-weight: 650;")
                grid.addWidget(value, index, 2, Qt.AlignmentFlag.AlignTop)
        box.addLayout(grid)
        return panel

    def _review(self):
        self.review_requested = True
        self.accept()
