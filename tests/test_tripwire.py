"""Synthetic tripwire history and offscreen controls. No scan, tray or network access."""
from concurrent.futures import Future
from contextlib import ExitStack
import json
import os
from pathlib import Path
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
from PySide6.QtCore import QCoreApplication, QEvent
from PySide6.QtWidgets import QApplication, QWidget

from mini_scanner import scans, tripwire, watch_panel


def reading(key="behavior", *, hit=False, review=False, state=None, **facts):
    """Construct a new worker result with only the requested evidence and scope."""
    state = state or ("review" if hit or review else "clear")
    items = [scans.Finding("PRIVATE indicator", "PRIVATE evidence", pid=9981,
                           path="/PRIVATE/sample", actionable=False, tripwire=hit)] if hit or review else []
    report = {"kind": key, "checked": 4, "gaps": 0, "matches": len(items), **facts}
    result = scans.Result(state, "PRIVATE status", items, report)
    return {key: scans.Progress(key, state, 100, 100, "PRIVATE task", result)}


class WarningHistoryTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.warning = tripwire.Warnings(self.root)

    def test_only_tripwire_indicators_latch_and_each_warning_resolves_separately(self):
        warning = self.warning
        self.assertFalse(warning.enabled)
        self.assertFalse(warning.observe(reading(review=True) | reading("network", hit=True), now=1))
        self.assertFalse(warning.pending)
        self.assertEqual(warning.observe(reading(hit=True) | reading("scripts", hit=True, gaps=1), now=5),
                         {"behavior", "scripts"})
        self.assertFalse(warning.observe(reading(hit=True), now=6))
        warning.observe(reading(), now=10)
        warning.observe(reading(), now=69)
        self.assertIn("behavior", warning.pending)
        warning.observe(reading(), now=70)
        self.assertEqual(set(warning.pending), {"scripts"})
        warning.observe(reading("scripts"), now=75)
        warning.observe(reading("scripts", hit=True), now=135)
        warning.observe(reading("scripts"), now=136)
        self.assertIn("scripts", warning.pending)
        warning.observe(reading("scripts"), now=196)
        self.assertFalse(warning.pending)

    def test_incomplete_attempt_breaks_the_clearance_interval(self):
        cases = [
            reading(state="cancelled"), reading(state="limited"), reading(state="error"),
            reading(gaps=1), reading(matches=1), reading(omitted=1),
            reading(unreadable=2), reading(kind="scripts"), reading(review=True),
            {"behavior": scans.Progress("behavior", "cancelled")},
        ]
        for state in cases:
            with self.subTest(state=state):
                self.warning.observe(reading(hit=True), now=1)
                self.warning.observe(reading(), now=5)
                self.warning.observe(state, now=65)
                self.warning.observe(reading(), now=125)
                self.assertIn("behavior", self.warning.pending)
                self.warning.observe(reading(), now=185)
                self.assertFalse(self.warning.pending)

    def test_feed_match_cannot_resolve_through_missing_stale_or_ambiguous_sources(self):
        warning = self.warning
        warning.observe(reading("botnet", hit=True, feed_matches=1, sources={"feodo": 20}), now=1)
        warning.observe(reading("botnet", hit=True, feed_matches=1, sources={"et": 15}), now=3)
        fresh = {"feodo": 20, "et": 15}
        self.assertEqual(set(warning.pending["botnet"]), set(fresh))
        warning.observe(reading("botnet", sources=fresh), now=10)
        for index, missing in enumerate(("expired", "unavailable", 0, False, None), start=1):
            warning.observe(reading("botnet", sources={"feodo": missing, "et": 15}), now=index * 100)
            self.assertIn("botnet", warning.pending)
        warning.observe(reading("botnet", sources={"feodo": 20}), now=600)
        warning.observe(reading("botnet", sources=fresh), now=700)
        self.assertIn("botnet", warning.pending)
        warning.observe(reading("botnet", sources=fresh), now=760)
        self.assertFalse(warning.pending)
        self.assertFalse(tripwire.Warnings(self.root).pending)

    def test_reopening_retains_indicator_requirements_but_never_reuses_a_negative(self):
        self.warning.enabled = True
        self.warning.observe(reading("botnet", hit=True, sources={"et": 2}, feed_matches=1), now=1)
        self.warning.observe(reading("botnet", sources={"et": 2}), now=5)
        raw = self.warning.path.read_text(encoding="utf-8")
        self.assertEqual(json.loads(raw), {"schema": 1, "enabled": True, "pending": {"botnet": ["et"]}})
        self.assertNotIn("PRIVATE", raw)
        warning = tripwire.Warnings(self.root)
        self.assertTrue(warning.enabled)
        warning.observe(reading("botnet", sources={"et": 2}), now=130)
        self.assertIn("botnet", warning.pending)
        warning.observe(reading("botnet", sources={"et": 2}), now=190)
        self.assertFalse(warning.pending)

    def test_unreadable_state_and_write_failure_are_visible_without_losing_in_memory_warning(self):
        self.warning.path.write_text('{"schema":1,"enabled":true,"pending":{"unknown":[]}}', encoding="utf-8")
        warning = tripwire.Warnings(self.root)
        self.assertTrue(warning.problem)
        self.assertFalse(warning.enabled)
        with patch.object(tripwire, "write_json", side_effect=OSError("PRIVATE failure")):
            warning.observe(reading(hit=True), now=1)
        self.assertTrue(warning.problem)
        self.assertNotIn("PRIVATE", warning.problem)
        self.assertIn("behavior", warning.pending)
        warning.save()
        self.assertFalse(warning.problem)
        self.assertIn("behavior", tripwire.Warnings(self.root).pending)


class TripwirePanelTests(unittest.TestCase):
    def setUp(self):
        self.app = QApplication.instance() or QApplication([])
        stack = ExitStack()
        self.addCleanup(stack.close)
        temp = stack.enter_context(tempfile.TemporaryDirectory())
        self.now = 10
        clock = SimpleNamespace(monotonic=lambda: self.now)
        stack.enter_context(patch.object(tripwire, "time", clock))
        stack.enter_context(patch.object(watch_panel, "time", clock))
        self.tray = stack.enter_context(patch.object(watch_panel, "QSystemTrayIcon"))
        self.tray.isSystemTrayAvailable.return_value = True
        self.tray.supportsMessages.return_value = True
        self.batch = stack.enter_context(patch.object(watch_panel, "ScanBatch"))
        self.modal = stack.enter_context(patch.object(watch_panel, "QApplication"))
        self.modal.activeModalWidget.return_value = None
        self.owner = owner = QWidget()
        owner.root = Path(temp)
        owner.tools = object()
        owner.scanning = False
        owner.guard_stop = threading.Event()
        owner.patch_panel = SimpleNamespace(busy_install=False)
        owner.workers = Mock()
        owner.workers.submit.side_effect = lambda *_: Future()
        owner._activity = Mock()
        self.panel = watch_panel.WatchPanel(owner)
        self.addCleanup(self._cleanup)

    def _cleanup(self):
        self.owner.guard_stop.set()
        self.panel.shutdown()
        self.owner.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    def _finish(self, state):
        self.panel.pending.set_result(state)
        self.panel._poll()
        self.assertFalse(self.panel.poll.isActive())

    def test_enable_single_flight_on_demand_and_disable_keep_warnings(self):
        panel = self.panel
        self.assertFalse(panel.enabled.isChecked() or panel.timer.isActive())
        self.assertTrue(panel.recheck.isEnabled())
        self.batch.assert_not_called()
        panel.enabled.click()
        self.assertTrue(panel.timer.isActive() and panel.reminders.isActive())
        self.assertEqual(panel.timer.interval(), 300000)
        self.assertTrue(tripwire.Warnings(self.owner.root).enabled)
        panel.check()
        self.batch.assert_called_once_with(self.owner.tools, panel.cancel, tripwire=True)
        self.assertFalse(panel.recheck.isEnabled())
        self._finish(reading(hit=True))
        self.assertFalse(panel.review.isHidden())
        self.assertIn("Unresolved", panel.alert.text())
        self.owner._activity.assert_called_once()
        panel.enabled.click()
        self.assertFalse(panel.timer.isActive() or panel.reminders.isActive())
        self.assertIn("behavior", panel.warnings.pending)
        self.assertFalse(tripwire.Warnings(self.owner.root).enabled)
        self.tray.return_value.hide.assert_called()
        panel.recheck.click()
        self.assertTrue(panel.poll.isActive())
        self._finish(reading(hit=True))
        self.assertEqual(self.tray.return_value.showMessage.call_count, 1)
        self.owner._activity.assert_called_once()

    def test_rate_limited_generic_notifications_and_automatic_clear(self):
        panel = self.panel
        panel.enabled.click()
        self._finish(reading(hit=True))
        notification = self.tray.return_value.showMessage
        self.assertEqual(notification.call_count, 1)
        self.assertNotIn("PRIVATE", str(notification.call_args))
        self.assertNotIn("9981", str(notification.call_args))
        self.assertNotIn("PRIVATE", panel.alert.text() + str(self.owner._activity.call_args))
        self.now += 899
        panel.observe(reading(hit=True))
        panel._notify()
        self.assertEqual(notification.call_count, 1)
        self.now += 1
        panel._notify()
        self.assertEqual(notification.call_count, 2)
        panel.observe(reading())
        self.now += 60
        panel.observe(reading())
        self.assertFalse(panel.warnings.pending or panel.records)
        self.assertTrue(panel.alert.isHidden() and panel.review.isHidden())
        self.tray.return_value.hide.assert_called()
        self.now += 900
        panel._notify()
        self.assertEqual(notification.call_count, 2)

    def test_unavailable_desktop_keeps_in_app_review(self):
        self.tray.isSystemTrayAvailable.return_value = False
        self.panel.enabled.click()
        self._finish(reading(hit=True))
        self.tray.assert_not_called()
        self.assertIn("Desktop alerts unavailable", self.panel.alert.text())
        self.assertFalse(self.panel.review.isHidden())
        with patch.object(watch_panel, "ReviewDialog") as review:
            self.panel.review.click()
            review.return_value.exec.assert_called_once()
            self.assertEqual(review.call_args.args[2][0][0], "behavior")

    def test_cancellation_or_worker_failure_invalidates_earlier_negative(self):
        for action in ("cancel", "error"):
            with self.subTest(action=action):
                panel = self.panel
                panel.observe(reading(hit=True))
                panel.observe(reading())
                panel.check()
                self.now += 60
                if action == "cancel":
                    panel.cancel.set()
                    self._finish(reading())
                else:
                    panel.pending.set_exception(OSError("PRIVATE"))
                    panel._poll()
                    self.assertNotIn("PRIVATE", panel.status.text())
                self.assertIn("behavior", panel.records)
                self.now += 60
                panel.observe(reading())
                self.assertIn("behavior", panel.warnings.pending)
                self.now += 60
                panel.observe(reading())
                self.assertFalse(panel.warnings.pending)

    def test_modal_full_scan_and_install_block_checks_then_shutdown_cancels_work(self):
        panel = self.panel
        self.owner.scanning = True
        panel.check()
        self.owner.scanning = False
        self.owner.patch_panel.busy_install = True
        panel.check()
        self.owner.patch_panel.busy_install = False
        self.modal.activeModalWidget.return_value = object()
        panel.check()
        self.modal.activeModalWidget.return_value = None
        self.batch.assert_not_called()
        panel.enabled.click()
        cancel = panel.cancel
        self.owner.guard_stop.set()
        panel.shutdown()
        self.assertTrue(cancel.is_set())
        self.assertFalse(panel.timer.isActive() or panel.reminders.isActive() or panel.poll.isActive())
        self._finish(reading(hit=True))
        panel.check()
        self.assertFalse(panel.warnings.pending)
        self.batch.assert_called_once()
        self.tray.assert_not_called()

    def test_restart_restores_warning_without_restoring_response_authority(self):
        self.panel.enabled.click()
        self._finish(reading("scripts", hit=True))
        self.panel.shutdown()
        self.panel = watch_panel.WatchPanel(self.owner)
        self.assertTrue(self.panel.enabled.isChecked())
        self.assertTrue(self.panel.timer.isActive())
        self.assertIn("scripts", self.panel.warnings.pending)
        self.assertFalse(self.panel.records)
        self.assertTrue(self.panel.review.isHidden())
        self.assertIn("Unresolved", self.panel.alert.text())
        self.assertNotIn("PRIVATE", self.panel.alert.text())
        self.panel._initial_check()
        self.assertTrue(self.panel.poll.isActive())
        self._finish(reading("scripts", hit=True))
        self.assertFalse(self.panel.review.isHidden())

    def test_disabling_during_a_check_discards_its_late_completion(self):
        self.panel.enabled.click()
        cancel = self.panel.cancel
        self.panel.enabled.click()
        self.assertTrue(cancel.is_set())
        self._finish(reading(hit=True))
        self.assertFalse(self.panel.warnings.pending or self.panel.records)
        self.assertFalse(self.panel.timer.isActive())
        self.tray.assert_not_called()
