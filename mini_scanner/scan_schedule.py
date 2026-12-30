"""Opt-in desktop scheduling. No OS job, background service or response actions."""
from __future__ import annotations

from datetime import datetime
import time

from PySide6.QtCore import QObject, QTimer
from PySide6.QtWidgets import QDialog, QHBoxLayout, QMessageBox, QRadioButton, QVBoxLayout

from .interface import button, label
from .storage import read_json, write_json
from .themeui import describe

MODES = {"off": "Off", "startup": "On open", "daily": "Daily", "weekly": "Weekly"}
INTERVAL = {"daily": 86400, "weekly": 7 * 86400}
IDLE_SECONDS = 30


class ScanSchedule(QObject):
    def __init__(self, owner):
        super().__init__(owner)
        self.owner = owner
        self.path = owner.root / "scan-schedule.json"
        self.opened = time.monotonic()
        self.checked = self.paused = False
        self.mode, self.last = "off", 0
        try:
            saved = read_json(self.path, 1024)
            mode, last = saved["mode"], saved["last"]
            if (type(saved["schema"]) is not int or saved["schema"] != 1 or mode not in MODES
                    or type(last) is not int or not 0 <= last <= 4_102_444_800):
                raise ValueError
            self.mode, self.last = mode, last
        except FileNotFoundError:
            pass
        except (ValueError, KeyError, TypeError, OSError, RecursionError):
            self.paused = True
        self.on_open = self.mode == "startup"
        self.button = button("")
        self.button.clicked.connect(self.configure)
        self.timer = QTimer(self, interval=15000)
        self.timer.timeout.connect(self.tick)
        owner.update_done.connect(self._checked)
        self._refresh()

    def _checked(self):
        self.checked = True

    def _status(self):
        if self.paused:
            return "Schedule paused. Save your preference again to restore scheduling."
        if self.mode == "off":
            return "Automatic full scans are off."
        if self.mode == "startup":
            return "Waiting for idle." if self.on_open else "Next scan when you reopen Mini Scanner."
        if self.due():
            return "Next scan when Mini Scanner is idle."
        return "Next scan after " + datetime.fromtimestamp(self.last + INTERVAL[self.mode]).strftime("%b %d, %H:%M")

    def _refresh(self):
        self.button.setText("Schedule · " + ("Paused" if self.paused else MODES[self.mode]))
        describe(self.button, "Schedule full scans. " + self._status())
        if self.paused or self.mode == "off":
            self.timer.stop()
        else:
            self.timer.start()

    def configure(self):
        dialog = QDialog(self.owner)
        dialog.setWindowTitle("Schedule full scans")
        dialog.setMinimumWidth(460)
        dialog.setStyleSheet("""
            QRadioButton { background: transparent; color: #edf5fd; padding: 3px; spacing: 8px; }
            QRadioButton::indicator { border: 1px solid #91a7bd; width: 12px; height: 12px; border-radius: 7px; }
            QRadioButton::indicator:checked { background: #67dff4; border-color: #67dff4; }
            QRadioButton:focus { color: #67dff4; }
        """)
        layout = QVBoxLayout(dialog)
        layout.setContentsMargins(20, 18, 20, 18)
        layout.setSpacing(10)
        layout.addWidget(label(self._status(), "MiniTitle", wrap=True))
        choices = {}
        for key, text in MODES.items():
            choices[key] = QRadioButton("When Mini Scanner opens" if key == "startup" else text)
            layout.addWidget(choices[key])
        choices[self.mode].setChecked(True)
        layout.addWidget(label(
            "Daily and weekly scans start when the app is idle, then every 24 hours or 7 days. "
            "If the app is closed, it catches up once when you return. Manual and stopped scans "
            "count toward the interval.",
            "MiniMuted", wrap=True))
        layout.addWidget(label(
            "This runs all available scanners. With a selected lockfile, OSV-Scanner sends package "
            "names and versions to OSV. Windows Defender may quarantine or remove threats under "
            "your Windows policy. Mini Scanner itself takes no automatic response actions.",
            "MiniMuted", wrap=True))
        row = QHBoxLayout()
        row.addStretch()
        cancel, save = button("Cancel"), button("Save schedule", primary=True)
        cancel.clicked.connect(dialog.reject)
        save.clicked.connect(dialog.accept)
        row.addWidget(cancel)
        row.addWidget(save)
        layout.addLayout(row)
        accepted = dialog.exec()
        dialog.deleteLater()
        if accepted:
            try:
                self.set_mode(next(key for key, choice in choices.items() if choice.isChecked()))
            except OSError:
                QMessageBox.warning(self.owner, "Schedule unchanged",
                                    "Could not save the schedule. The previous setting is still in effect.")

    def set_mode(self, mode):
        if mode not in MODES:
            raise ValueError("Unknown scan interval.")
        last = self.last if mode in INTERVAL and self.mode in INTERVAL else 0
        write_json(self.path, {"schema": 1, "mode": mode, "last": last})
        self.on_open = self.on_open and mode == "startup"
        self.mode, self.last, self.paused = mode, last, False
        self._refresh()

    def due(self):
        if self.paused or self.mode == "off":
            return False
        if self.mode == "startup":
            return self.on_open
        return not self.last or time.time() >= self.last + INTERVAL[self.mode]

    def started(self):
        """Consume the interval on start so cancelling cannot cause an immediate retry."""
        if self.paused or self.mode == "off":
            return
        self.on_open = False
        if self.mode in INTERVAL:
            self.last = int(time.time())
            try:
                write_json(self.path, {"schema": 1, "mode": self.mode, "last": self.last})
            except OSError:
                self.paused = True
                self.owner._activity("Schedule paused for this session. Could not save the scan start.")
        self._refresh()

    def tick(self):
        if not self.due():
            return
        window = self.owner
        now = time.monotonic()
        # Allow startup work to settle even if an update check was deferred.
        if not self.checked and now - self.opened < 90:
            return
        if (now - max(self.opened, window.last_input) < IDLE_SECONDS
                or window.guard_stop.is_set() or window.guard_busy or window.patch_panel.future
                or window.auto_record or window.restart_for_update or window._auto_update_busy()):
            return
        window._activity("Scheduled full scan · " + MODES[self.mode])
        window._start_scan()
