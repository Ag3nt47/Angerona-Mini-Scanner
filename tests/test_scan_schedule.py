"""Use an inert desktop stub and a temporary schedule, never a live scan."""
import os
from pathlib import Path
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from PySide6.QtCore import QTimer, Signal
from PySide6.QtWidgets import QApplication, QLabel, QRadioButton, QWidget

from mini_scanner.scan_schedule import INTERVAL, ScanSchedule


class Desktop(QWidget):
    update_done = Signal()

    def __init__(self, root):
        super().__init__()
        self.root = root
        self.last_input = 0
        self.guard_stop = threading.Event()
        self.guard_busy = self.restart_for_update = False
        self.patch_panel = SimpleNamespace(future=None)
        self.auto_record = None
        self._auto_update_busy = Mock(return_value=False)
        self._activity = Mock()
        self.schedule = ScanSchedule(self)
        self._start_scan = Mock(side_effect=self.schedule.started)


class ScheduleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.clock = self.enterContext(patch("mini_scanner.scan_schedule.time"))
        self.clock.time.return_value = 1_800_000_000
        self.clock.monotonic.return_value = 100
        self.window = self.open_window()

    def open_window(self):
        window = Desktop(self.root)
        self.addCleanup(window.deleteLater)
        self.addCleanup(window.schedule.timer.stop)
        return window

    def test_desktop_dialog_requires_save_and_describes_external_scanners(self):
        texts = []

        def choose(accept):
            dialog = self.app.activeModalWidget()
            texts.extend(item.text() for item in dialog.findChildren(QLabel))
            for choice in dialog.findChildren(QRadioButton):
                if choice.text() == "Weekly":
                    choice.click()
            dialog.accept() if accept else dialog.reject()

        schedule = self.window.schedule
        QTimer.singleShot(0, lambda: choose(False))
        schedule.button.click()
        self.assertFalse(schedule.path.exists())
        self.assertIn("package names and versions", " ".join(texts))
        self.assertIn("Windows Defender", " ".join(texts))
        QTimer.singleShot(0, lambda: choose(True))
        schedule.button.click()
        self.assertEqual(self.open_window().schedule.mode, "weekly")

    def test_default_off_and_corrupt_preferences_never_start(self):
        schedule = self.window.schedule
        self.assertFalse(schedule.timer.isActive())
        self.assertFalse(schedule.due())
        for bad in ("{", "[]", '{"schema":1,"mode":"daily","last":true}',
                    '{"schema":1,"mode":"every-second","last":0}'):
            schedule.path.write_text(bad)
            window = self.open_window()
            self.assertTrue(window.schedule.paused)
            self.assertFalse(window.schedule.due())

    def test_startup_waits_for_next_open_then_idle_and_startup_checks_once(self):
        self.window.schedule.set_mode("startup")
        self.assertFalse(self.window.schedule.due())
        window = self.open_window()
        window.schedule.tick()
        self.clock.monotonic.return_value = 140
        window.schedule.tick()
        window._start_scan.assert_not_called()
        window.update_done.emit()
        window.last_input = 135
        window.schedule.tick()
        window._start_scan.assert_not_called()
        self.clock.monotonic.return_value = 170
        window.schedule.tick()
        window.schedule.tick()
        window._start_scan.assert_called_once()
        self.assertTrue(self.open_window().schedule.due())

    def test_busy_work_and_pending_restart_defer_missed_runs(self):
        window = self.window
        schedule = window.schedule
        schedule.set_mode("daily")
        self.clock.monotonic.return_value = 200  # No startup notification.
        window._auto_update_busy.return_value = True
        schedule.tick()
        window._auto_update_busy.return_value = False
        for owner, name in ((window, "auto_record"), (window, "restart_for_update"),
                            (window.patch_panel, "future"), (window, "guard_busy")):
            with patch.object(owner, name, True):
                schedule.tick()
        window._start_scan.assert_not_called()
        schedule.tick()
        window._start_scan.assert_called_once()
        self.clock.time.return_value += 10 * INTERVAL["daily"]
        late = self.open_window()
        self.clock.monotonic.return_value = 300
        late.schedule.tick()
        late.schedule.tick()
        late._start_scan.assert_called_once()
        self.assertFalse(self.open_window().schedule.due())

    def test_manual_and_stopped_scans_count_until_the_interval_expires(self):
        for mode, seconds in INTERVAL.items():
            schedule = self.window.schedule
            schedule.set_mode(mode)
            schedule.started()
            self.clock.time.return_value += seconds - 1
            self.assertFalse(self.open_window().schedule.due())
            self.clock.time.return_value += 1
            self.assertTrue(self.open_window().schedule.due())
            schedule.set_mode("off")
            self.assertFalse(self.open_window().schedule.due())

    def test_failed_preference_change_does_not_enable_and_failed_start_write_pauses(self):
        schedule = self.window.schedule
        with patch("mini_scanner.scan_schedule.write_json", side_effect=OSError):
            with self.assertRaises(OSError):
                schedule.set_mode("daily")
        self.assertFalse(schedule.due())
        schedule.set_mode("weekly")
        with patch("mini_scanner.scan_schedule.write_json", side_effect=OSError):
            schedule.started()
        self.assertTrue(schedule.paused)
        self.assertFalse(schedule.timer.isActive())
        self.assertFalse(schedule.due())
