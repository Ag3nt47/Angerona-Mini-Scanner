"""Automatic install-and-restart of a verified desktop update."""
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from mini_scanner import VERSION, app_updates
from mini_scanner.storage import write_json

RECORD = {"asset": "a" * 64, "tree": "b" * 64, "version": "987.0.0", "kind": "portable"}


def staged(root, record=RECORD):
    updates = app_updates.AppUpdates(root)
    updates.root.mkdir()
    write_json(updates.root / "pending.json", record)
    return updates


class AutomaticUpdateTests(unittest.TestCase):
    def packaged(self, folder):
        return (patch.object(app_updates.sys, "frozen", True, create=True),
                patch.object(app_updates, "elevated", return_value=False),
                patch.object(app_updates, "installation", return_value=("portable", Path(folder) / "app")))

    def test_a_staged_update_gets_one_automatic_restart(self):
        with tempfile.TemporaryDirectory() as folder:
            updates = staged(Path(folder))
            frozen, user, local = self.packaged(folder)
            with frozen, user, local:
                self.assertEqual(updates.automatic(), RECORD)
                updates.mark_automatic(RECORD)
                # A package that failed to install must not restart the app again.
                self.assertIsNone(updates.automatic())
                self.assertEqual(updates.installable()[0], RECORD)
                newer = dict(RECORD, asset="c" * 64, version="988.0.0")
                write_json(updates.root / "pending.json", newer)
                self.assertEqual(updates.automatic(), newer)

    def test_no_automatic_restart_where_the_update_cannot_install(self):
        with tempfile.TemporaryDirectory() as folder:
            updates = staged(Path(folder))
            with patch.object(app_updates.sys, "frozen", False, create=True):
                self.assertIsNone(updates.automatic())
            frozen, _, local = self.packaged(folder)
            with frozen, local, patch.object(app_updates, "elevated", return_value=True):
                self.assertIsNone(updates.automatic())
            frozen, user, _ = self.packaged(folder)
            with frozen, user, patch.object(app_updates, "installation", return_value=None):
                self.assertIsNone(updates.automatic())
            self.assertIsNone(app_updates.AppUpdates(Path(folder) / "empty").automatic())

    def failed_install(self, folder, restart):
        root = Path(folder)
        record = dict(RECORD, version=VERSION)
        updates = staged(root, record)
        target = root / "installed" / "AngeronaMiniScanner"
        target.parent.mkdir()
        target.write_bytes(b"installed")
        binary = app_updates.payload_at(updates.root / record["asset"], "portable")[1]
        write_json(updates.root / "handoff.json", {"ready": record, "target": str(target), "old": "0" * 64,
                                                   "pid": 2 ** 22 + 12345, "started": 0, "restart": restart})
        with patch.object(app_updates.sys, "executable", str(binary)), patch.object(app_updates, "elevated", return_value=False), \
                patch.object(app_updates, "tree_digest", return_value=record["tree"]), \
                patch.object(app_updates, "installation", return_value=("portable", target.parent)), \
                patch.object(app_updates.psutil, "Process", side_effect=app_updates.psutil.NoSuchProcess(1)), \
                patch.object(app_updates.subprocess, "Popen") as popen:
            status = app_updates.apply_staged(root)
        outcome = app_updates.read_json(updates.root / "result.json", 8192)
        return status, outcome, popen, target

    def test_a_failed_install_reopens_the_installed_app_after_a_restart(self):
        with tempfile.TemporaryDirectory() as folder:
            status, outcome, popen, target = self.failed_install(folder, True)
            self.assertEqual((status, outcome["status"]), (1, "failed"))
            self.assertIn("changed since staging", outcome["message"])
            self.assertEqual(popen.call_args.args[0], [str(target)])
            self.assertEqual(target.read_bytes(), b"installed")

    def test_a_failed_install_on_close_does_not_reopen_the_app(self):
        with tempfile.TemporaryDirectory() as folder:
            status, _, popen, _ = self.failed_install(folder, False)
            self.assertEqual(status, 1)
            popen.assert_not_called()


class AutomaticRestartWindowTests(unittest.TestCase):
    def setUp(self):
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        from PySide6.QtWidgets import QApplication

        from mini_scanner import ui

        self.ui = ui
        self.app = QApplication.instance() or QApplication([])
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.clock = [1000.0]
        for target in (patch.object(ui.MiniWindow, "_check_updates"), patch.object(ui.time, "monotonic", lambda: self.clock[0]),
                       patch.object(ui.AppUpdates, "automatic", return_value=RECORD), patch.object(ui.AppUpdates, "mark_automatic"),
                       patch.object(ui.AppUpdates, "schedule", return_value=False)):
            target.start()
            self.addCleanup(target.stop)
        self.window = ui.MiniWindow(Path(self.folder.name))
        self.window.close = Mock()
        self.addCleanup(self.window.deleteLater)

    def test_idle_app_counts_down_then_restarts_to_install(self):
        window = self.window
        self.assertTrue(window.auto_install.isChecked())
        self.assertTrue(window.auto_timer.isActive())
        window._auto_update_tick()
        self.assertIn("restarting to install in 10 s", window.tool_summary.text())
        self.clock[0] += self.ui.AUTO_COUNTDOWN - 1
        window._auto_update_tick()
        self.assertIn("in 1 s", window.activity.text())
        window.close.assert_not_called()
        self.clock[0] += 1
        window._auto_update_tick()
        self.ui.AppUpdates.mark_automatic.assert_called_once_with(RECORD)
        self.assertTrue(window.restart_for_update)
        window.close.assert_called_once()
        self.assertFalse(window.auto_timer.isActive())

    def test_input_and_running_work_postpone_the_restart(self):
        window = self.window
        window._auto_update_tick()
        self.clock[0] += 5
        window.last_input = self.clock[0]
        window._auto_update_tick()
        self.assertIsNone(window.auto_deadline)
        self.assertIn("when Mini Scanner is idle", window.tool_summary.text())
        self.clock[0] += self.ui.AUTO_IDLE + self.ui.AUTO_COUNTDOWN + 1
        window.scanning = True
        window._auto_update_tick()
        self.assertIsNone(window.auto_deadline)
        window.scanning = False
        window.compose.setPlainText("draft")
        window._auto_update_tick()
        self.assertIsNone(window.auto_deadline)
        window.compose.clear()
        window._auto_update_tick()
        self.assertIsNotNone(window.auto_deadline)
        window.close.assert_not_called()

    def test_setting_turns_the_automatic_restart_off_and_is_remembered(self):
        window = self.window
        window._auto_update_tick()
        window.auto_install.setChecked(False)
        self.assertFalse(window.auto_timer.isActive())
        self.assertIn("installs when Mini Scanner closes", window.tool_summary.text())
        self.clock[0] += 60
        window._auto_update_tick()
        window.close.assert_not_called()
        self.assertFalse(window._automatic_updates())
        window.auto_install.setChecked(True)
        self.assertTrue(window.auto_timer.isActive())

    def test_a_package_that_changed_during_the_countdown_is_not_installed(self):
        window = self.window
        window._auto_update_tick()
        self.clock[0] += self.ui.AUTO_COUNTDOWN
        self.ui.AppUpdates.automatic.return_value = None
        window._auto_update_tick()
        window.close.assert_not_called()
        self.assertFalse(window.auto_timer.isActive())


if __name__ == "__main__":
    unittest.main()
