"""Inert end-to-end checks for the tripwire batch and desktop event wiring."""
import os
from pathlib import Path
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
from PySide6.QtWidgets import QApplication

from mini_scanner import activity_checks, file_checks, intelligence, scans, ui
from mini_scanner.tripwire import Warnings


class GuardIntegration(unittest.TestCase):
    def setUp(self):
        self.app = QApplication.instance() or QApplication([])
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name).resolve()
        self.root = self.home / "state"
        self.root.mkdir()
        for mock in (patch.object(Path, "home", return_value=self.home),
                     patch.object(ui.MiniWindow, "_check_updates"),
                     patch.object(ui.AppUpdates, "automatic", return_value=None),
                     patch.object(ui.AppUpdates, "schedule"),
                     patch.object(ui.WatchPanel, "_desktop_supported", return_value=False)):
            mock.start()
            self.addCleanup(mock.stop)
        self.window = ui.MiniWindow(self.root)
        self.addCleanup(self.window.deleteLater)
        self.addCleanup(self.window.close)

    def test_startup_notices_fallback_and_failure(self):
        window = self.window
        # Use the normal update pool. No repository, tool, or network calls.
        fixture = (time.time() - 1, frozenset({"1.1.1.1"}))
        with (patch.object(window, "_check_one"), patch.object(window, "_check_app"),
              patch.object(window, "_check_advanced"), patch.object(window, "_supply_requirements"),
              patch.object(intelligence, "_download", side_effect=[intelligence.Outdated(), fixture])):
            window._all_updates()
        self.app.processEvents()
        self.assertIn("1 active", window.definition_status.text())
        self.assertIn("Feodo Tracker outdated", window.definition_status.text())
        self.assertIn("Emerging Threats current", window.definition_status.text())
        messages = window.definition_history.toPlainText()
        stages = ["Retrieving", "Validating", "Installing", "Installed"]
        offsets = [messages.index("Emerging Threats · " + stage) for stage in stages]
        self.assertEqual(offsets, sorted(offsets))
        self.assertNotIn("1.1.1.1", messages)
        with patch.object(intelligence, "_download", side_effect=OSError("offline")):
            window._update_definitions()
        self.assertIn("Emerging Threats cached", window.definition_status.text())
        self.assertIn("Could not update", window.definition_history.toPlainText())
        self.assertIn("Feodo Tracker unavailable", window.definition_status.text())
        newer = (time.time(), frozenset({"1.1.1.1", "8.8.8.8"}))
        with patch.object(intelligence, "_download", side_effect=[OSError(), newer]):
            window._update_definitions()
        self.assertIn("Updating definitions · 1 new", window.definition_history.toPlainText())
        self.assertIn("2 active", window.definition_status.text())
        window._update_result(ui.Update("clam", "ClamAV", "installed", "Local folder"))
        self.assertIn("ClamAV · Signature database installed", window.definition_history.toPlainText())

    def test_watch_batch_reuses_inventory_and_routes_only_local_checks(self):
        window = self.window
        folder = self.home / "Downloads"
        folder.mkdir()
        sample = folder / "inert.py"
        sample.write_text('fixture = "xmrig stratum://pool.invalid"')
        startup = self.home / "empty"
        startup.mkdir()
        item = dict(pid=50042, exe=str(self.home / "example"), name="example")

        def activity(stop, processes, *, indicators):
            self.assertEqual(indicators, {"1.1.1.1"})
            rows, _ = processes()
            return activity_checks._Sample(rows=[activity_checks._Observation(rows[0])],
                                           seconds=1.8, feed_pids={50042}, sent_bps=0, received_bps=0)

        with (patch.object(scans, "process_data", return_value=([item], 0)) as processes,
              patch.object(scans, "file_scope", return_value=([sample], 0)) as inventory,
              patch.object(file_checks, "_sources", return_value=(("script", startup),)),
              patch.object(activity_checks, "sample_activity", side_effect=activity) as sampler,
              patch.object(intelligence, "load", return_value=intelligence.Indicators(
                  frozenset({"1.1.1.1"}), {"et": 1, "feodo": "expired"})) as feeds,
              patch.object(scans.ScanBatch, "_load_tools", side_effect=AssertionError("Full scan")),
              patch.object(scans, "command", side_effect=AssertionError("Unexpected subprocess"))):
            window.watch.enabled.click()
            state = window.watch.pending.result(timeout=10)
            window.watch._poll()
        self.assertEqual(set(state), scans.TRIPWIRE_KEYS)
        for mock in (processes, inventory, sampler, feeds):
            mock.assert_called_once()
        self.assertFalse(any(p.state in {"error", "cancelled", "running"} for p in state.values()))
        self.assertTrue(scans.no_actions(state["verification"]))
        self.assertEqual(state["botnet"].result.report["indicators"], 1)
        self.assertFalse(state["botnet"].result.findings[0].actionable)
        self.assertEqual(state["scripts"].result.findings[0].file.path, sample)
        self.assertEqual(set(window.watch.records), {"botnet", "scripts"})
        reloaded = Warnings(self.root)
        self.assertTrue(reloaded.enabled)
        self.assertEqual(reloaded.pending, {"botnet": ["et"], "scripts": []})
        self.assertNotIn("inert.py", reloaded.path.read_text())

    def test_live_alert_precedes_full_scan_and_survives_interruption_and_saved_review(self):
        window = self.window
        window.scanning = True
        hit = scans.Finding("Synthetic indicator", "Inert", tripwire=True, actionable=False)
        result = scans.Result("review", "Review", [hit], {"kind": "scripts"})
        state = dict(window.last, scripts=scans.Progress("scripts", "review", 100, 100, "Review", result))
        window._render(state)
        self.assertIn("Script Guard", window.watch.alert.text())
        window.stop.set()
        window._scan_complete((state, ""))
        window.stop.clear()
        clean = scans.Result("clear", "No matches", report={"kind": "scripts"})
        scanner = next(s for s in scans.BUILTINS if s.key == "scripts")
        scans.store_review(self.root, (scanner,), {"scripts": scans.Progress(
            "scripts", "clear", 100, 100, "Done", clean)})
        with patch.object(window.watch, "observe") as observe:
            window._refresh_review()
            observe.assert_not_called()
        self.assertIn("scripts", window.watch.warnings.pending)
        self.assertTrue(scans.TRIPWIRE_KEYS.issubset(window.widgets))
        window._verification_result(scans.Result("review", "Returned", [hit], {"kind": "verification"}))
        self.assertIn("verification", window.watch.warnings.pending)
        self.assertEqual(window.last["verification"].state, "review")

    def test_display_name_never_authorizes_a_host_application(self):
        processes = [dict(pid=42, name="xmrig", exe=str(self.home / "python.exe"))]
        with (patch.object(scans, "process_data", return_value=(processes, 0)),
              patch.object(scans, "user_file") as identity):
            result = scans.scan_miners(lambda *_: None, threading.Event(), self.window.tools)
        self.assertEqual(result.state, "review")
        identity.assert_not_called()
        self.assertFalse(result.findings[0].actionable)
        self.assertFalse(result.findings[0].tripwire)
