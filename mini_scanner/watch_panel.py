"""Nonblocking tripwire and desktop notifications, only while the GUI runs."""
from __future__ import annotations

from datetime import datetime
import threading
import time

from PySide6.QtCore import QTimer
from PySide6.QtWidgets import QApplication, QCheckBox, QFrame, QHBoxLayout, QSystemTrayIcon, QVBoxLayout

from .interface import button, label
from .review import ReviewDialog
from .scans import BUILTINS, ScanBatch, TRIPWIRE_KEYS, no_actions
from .themeui import describe
from .tripwire import CHECK_SECONDS, REMINDER_SECONDS, Warnings

NAMES = {scanner.key: scanner.name for scanner in BUILTINS}


class WatchPanel(QFrame):
    def __init__(self, owner):
        super().__init__(owner)
        self.owner = owner
        self.warnings = Warnings(owner.root)
        self.records = {}
        self.pending = self.cancel = self.tray = None
        self.last_notification = None
        self.last_status = ""
        self.setObjectName("MiniCard")
        layout = QVBoxLayout(self)
        layout.setContentsMargins(15, 7, 15, 7)
        layout.setSpacing(4)
        row = QHBoxLayout()
        row.setSpacing(12)
        self.enabled = QCheckBox("Tripwire")
        self.enabled.setObjectName("TripwireToggle")
        self.enabled.setChecked(self.warnings.enabled)
        describe(self.enabled, "Check local activity every five minutes while Mini Scanner is open. "
                 "Unresolved alerts repeat every 15 minutes on supported desktops. No automatic removal.")
        row.addWidget(self.enabled)
        self.status = label("", "MiniMeta", wrap=True)
        row.addWidget(self.status, 1)
        self.recheck = button("Check now", "radar")
        describe(self.recheck, "Run the seven local tripwire checks once, without starting a full scan.")
        self.recheck.clicked.connect(self.check)
        row.addWidget(self.recheck)
        self.review = button("Review alerts", "arrow")
        self.review.clicked.connect(self._review)
        row.addWidget(self.review)
        layout.addLayout(row)
        self.alert = label("", "MiniMuted", wrap=True)
        self.alert.setStyleSheet("color:#ffb177; font-weight:600;")
        layout.addWidget(self.alert)
        self.timer = QTimer(self, interval=CHECK_SECONDS * 1000)
        self.timer.timeout.connect(self.check)
        self.reminders = QTimer(self, interval=60000)
        self.reminders.timeout.connect(self._notify)
        self.poll = QTimer(self, interval=180)
        self.poll.timeout.connect(self._poll)
        self.enabled.toggled.connect(self._toggle)
        self._configure()
        if self.enabled.isChecked():
            QTimer.singleShot(18000, self, self._initial_check)

    def _initial_check(self):
        if self.timer.isActive() and not self.last_status:
            self.check()

    def _toggle(self, enabled):
        self.warnings.enabled = enabled
        self.warnings.save()
        self._configure()
        if enabled:
            self.check()

    def _configure(self):
        if self.warnings.enabled:
            self.timer.start()
            self.reminders.start()
            self._notify()
        else:
            self.timer.stop()
            self.reminders.stop()
            if self.cancel:
                self.cancel.set()
            if self.tray:
                self.tray.hide()
        self._render()

    def _render(self):
        if self.pending:
            status = "Checking local indicators…"
        elif self.warnings.enabled:
            status = "Every 5 min while open"
        else:
            status = "Off · On-demand checks available"
        if not self.pending and self.last_status:
            status += "  ·  " + self.last_status
        self.status.setText(status)
        self.recheck.setEnabled(not self.pending and not self.owner.scanning)
        self.review.setVisible(bool(self.records))
        message = self.warnings.problem
        if self.warnings.pending:
            names = ", ".join(NAMES[key] for key in sorted(self.warnings.pending))
            message = f"Unresolved · {names}. Two complete checks at least a minute apart must find no match. " + message
            if self.warnings.enabled and not self._desktop_supported():
                message += "Desktop alerts unavailable. In-app alerts remain active."
        self.alert.setText(message)
        self.alert.setVisible(bool(message))

    @staticmethod
    def _desktop_supported():
        return QSystemTrayIcon.isSystemTrayAvailable() and QSystemTrayIcon.supportsMessages()

    def _notify(self):
        if not self.warnings.enabled or not self.warnings.pending or not self._desktop_supported():
            return
        now = time.monotonic()
        if self.last_notification is not None and now - self.last_notification < REMINDER_SECONDS:
            return
        if self.tray is None:
            self.tray = QSystemTrayIcon(self.owner.windowIcon(), self)
            self.tray.setToolTip("Angerona Mini Scanner · unresolved alerts")
            self.tray.messageClicked.connect(self._reveal)
            self.tray.activated.connect(lambda *_: self._reveal())
        self.tray.show()
        self.tray.showMessage("Angerona Mini Scanner", "An indicator still needs review. Open Mini Scanner to recheck.",
                              QSystemTrayIcon.MessageIcon.Warning, 10000)
        self.last_notification = now

    def _reveal(self):
        self.owner.showNormal() if self.owner.isMinimized() else self.owner.show()
        self.owner.raise_()
        self.owner.activateWindow()

    def _review(self):
        rows = [(key, NAMES[key], item) for key, items in self.records.items() for item in items]
        ReviewDialog(self.owner, "Tripwire · last observed indicators", rows).exec()

    def check(self):
        if (self.pending or self.owner.scanning or self.owner.guard_stop.is_set()
                or self.owner.patch_panel.busy_install or QApplication.activeModalWidget()):
            return
        self.cancel = threading.Event()
        batch = ScanBatch(self.owner.tools, self.cancel, tripwire=True)
        self.pending = self.owner.workers.submit(batch.run, lambda _: None)
        self.poll.start()
        self._render()

    def _poll(self):
        if not self.pending or not self.pending.done():
            return
        self.poll.stop()
        future, self.pending = self.pending, None
        cancel, self.cancel = self.cancel, None
        if cancel.is_set():
            self.warnings.interrupt()
        else:
            try:
                state = future.result()
            except Exception:
                self.warnings.interrupt()
                self.last_status = "Check interrupted. Earlier warnings retained."
            else:
                self.observe(state)
        self._render()

    def observe(self, state):
        """Never pass an imported report to this method."""
        subset = {key: progress for key, progress in state.items() if key in TRIPWIRE_KEYS}
        if not subset:
            return
        newly_detected = self.warnings.observe(subset)
        for key, progress in subset.items():
            if key not in self.warnings.pending:
                self.records.pop(key, None)
            elif progress.result:
                findings = [item for item in progress.result.findings if item.tripwire]
                if findings:
                    self.records[key] = findings
        if newly_detected:
            self.owner._activity("Tripwire · " + ", ".join(NAMES[key] for key in sorted(newly_detected)))
        if not self.warnings.pending and self.tray:
            self.tray.hide()
        if len(subset) > 1:
            partial = sum(not no_actions(item) and (
                item.state not in {"clear", "review"} or bool(item.result and
                (item.result.report.get("gaps") or item.result.report.get("unreadable"))))
                for item in subset.values())
            self.last_status = datetime.now().strftime("%H:%M") + (f" · {partial} limited" if partial else " · Checked")
        self._notify()
        self._render()

    def shutdown(self):
        self.warnings.interrupt()
        self.timer.stop()
        self.reminders.stop()
        self.poll.stop()
        if self.cancel:
            self.cancel.set()
        if self.tray:
            self.tray.hide()
