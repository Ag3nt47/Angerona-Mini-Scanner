"""Regression coverage for scan deadlines, file coverage, and osquery batching."""
import json
import os
from pathlib import Path
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

from mini_scanner import project_scans, scans, tools


class ScannerTests(unittest.TestCase):
    def test_one_inventory_per_run_preserves_rule_matches_and_gaps(self):
        with tempfile.TemporaryDirectory() as home:
            root = Path(home)
            sample = root / "example"
            sample.write_bytes(b"example")
            rules = [
                {"title": "name", "type": "process_name", "value": "example"},
                {"title": "digest", "type": "process_sha256", "value": scans.sha256_file(sample, 100)},
                {"title": "port", "type": "listen_port", "value": "8100"},
            ]
            pack = root / "rules.pack"
            pack.write_text(json.dumps({"name": "Test", "schema": 1, "rules": rules}), encoding="utf-8")
            item = {"name": "Test", "repo": "example/rules", "path": pack, "sha256": scans.sha256_file(pack, 1024)}
            tools = scans.Tools(root)
            keys = [f"pack-{i}" for i in range(8)]
            with patch.object(tools, "packs", return_value=dict.fromkeys(keys, item)):
                batch = scans.ScanBatch(tools, threading.Event())
            batch.scanners = tuple(row for row in batch.scanners if row.key in {"network", "miner", *keys})
            processes = [{"name": "Example", "exe": str(sample), "pid": 10},
                         {"name": "unreadable", "exe": None, "pid": 11}]
            listeners = {("127.0.0.1", 8100, 10)}
            with patch.object(scans, "process_data", return_value=(processes, 1)) as processes_read, \
                    patch.object(scans, "accessible_listeners", return_value=(listeners, True)) as ports_read, \
                    patch.object(scans, "checked_pack", wraps=scans.checked_pack) as verified, \
                    patch.object(scans, "sha256_file", wraps=scans.sha256_file) as hashed:
                for run, expected in enumerate((["name", "digest", "port"], ["name", "port"]), 1):
                    state = batch.run(lambda _: None)
                    for key in keys:
                        self.assertEqual(state[key].state, "review")
                        result = state[key].result
                        self.assertEqual([row.title for row in result.findings], expected)
                        self.assertEqual(result.report["gaps"], 3)
                    self.assertEqual(processes_read.call_count, run)
                    self.assertEqual(ports_read.call_count, run)
                    self.assertEqual(sum(c.args[0] == sample for c in hashed.call_args_list), run)
                    self.assertEqual(verified.call_count, len(keys) * run)
                    sample.write_bytes(b"changed")

    def test_standalone_scanners_still_accept_tools(self):
        with tempfile.TemporaryDirectory() as folder:
            source = tools.Tools(Path(folder))
            stop = threading.Event()
            with patch.object(scans, "process_data", return_value=([], 0)) as processes, \
                    patch.object(scans, "accessible_listeners", return_value=(set(), False)) as listeners:
                scans.scan_miners(lambda *_: None, stop, tools=source)
                scans.scan_network(lambda *_: None, stop, source)
                processes.assert_called_once_with(stop)
                listeners.assert_called_once_with(stop)

    def test_only_verified_bytes_are_parsed_and_pack_size_is_bounded(self):
        with tempfile.TemporaryDirectory() as folder:
            pack = Path(folder) / "rules.pack"
            rules = [{"title": "port", "type": "listen_port", "value": "8100"}]
            pack.write_text(json.dumps({"name": "Test", "schema": 1, "rules": rules}), encoding="utf-8")
            item = {"path": pack, "sha256": scans.sha256_file(pack, tools.MAX_PACK)}
            with patch.object(Path, "open", wraps=pack.open) as opened, \
                    patch.object(scans, "accessible_listeners", return_value=(set(), False)):
                result = scans.scan_pack(lambda *_: None, threading.Event(), item)
                self.assertEqual(result.state, "clear")
                opened.assert_called_once_with("rb")

            pack.write_bytes(b"unverified")
            with self.assertRaisesRegex(ValueError, "digest"):
                scans.scan_pack(lambda *_: None, threading.Event(), item)
            pack.write_bytes(bytes(tools.MAX_PACK + 1))
            with self.assertRaisesRegex(ValueError, "size limit"):
                scans.scan_pack(lambda *_: None, threading.Event(), item)

    def test_cached_inventories_respect_cancel_and_collect_only_requested_data(self):
        stop = threading.Event()
        with patch.object(scans, "process_data") as processes, \
                patch.object(scans, "accessible_listeners", return_value=(set(), False)) as listeners:
            inventory = scans._ScanInventory(stop)
            self.assertEqual(inventory.listeners(), (set(), False))
            stop.set()
            with self.assertRaises(scans.Cancelled):
                inventory.listeners()
            processes.assert_not_called()
            listeners.assert_called_once()

    def test_osquery_collects_all_three_rows_in_one_process(self):
        output = json.dumps([{"name": "macOS", "version": "13.7.8", "processes_total": "9", "listening_total": "3"}])
        with patch.object(scans, "command", return_value=(0, output)) as command:
            result = project_scans.osquery_inventory("osqueryi", None, lambda *_: None, threading.Event())
        self.assertEqual(result.state, "clear")
        self.assertEqual([item.detail for item in result.findings], ["name: macOS · version: 13.7.8", "total: 9", "total: 3"])
        command.assert_called_once()

    def test_osquery_fallback_preserves_other_available_results(self):
        payload = [(1, "table unavailable"), (0, '[{"name":"macOS"}]'), (1, "table unavailable"),
                   (0, '[{"total":"3"}]')]
        with patch.object(scans, "command", side_effect=payload) as command:
            result = project_scans.osquery_inventory("osqueryi", None, lambda *_: None, threading.Event())
        self.assertEqual(result.state, "limited")
        self.assertEqual([item.title for item in result.findings], ["Operating system", "Listening ports"])
        self.assertEqual(command.call_count, 4)

    def test_unreadable_scan_folder_counts_toward_coverage_gaps(self):
        with tempfile.TemporaryDirectory() as home:
            root = Path(home).resolve()
            (root / "Downloads").mkdir()

            def unreadable(_folder, *, onerror, followlinks):
                self.assertFalse(followlinks)
                onerror(PermissionError("Scan folder is unreadable"))
                return iter(())

            with patch.object(Path, "home", return_value=root), patch.object(scans.os, "walk", unreadable):
                self.assertEqual(scans.file_scope(threading.Event()), ([], 1))

    def test_fast_child_cannot_bypass_the_temporary_storage_budget(self):
        with tempfile.TemporaryDirectory() as folder:
            command = [sys.executable, "-c", "from pathlib import Path; Path('report').write_bytes(b'x' * 32)"]
            with self.assertRaisesRegex(ValueError, "temporary storage budget"):
                scans.command(command, threading.Event(), work=Path(folder), budget=16)

    @unittest.skipIf(scans.WINDOWS, "Command-line signal behavior differs on Windows")
    def test_report_producers_can_finish_after_the_soft_deadline(self):
        command = [sys.executable, "-c", "import time\ntry:\n time.sleep(15)\nexcept KeyboardInterrupt:\n print('partial report')"]
        code, output = scans.command(command, threading.Event(), timeout=1, finish_on_timeout=True)
        self.assertEqual((code, output.strip()), (0, "partial report"))


class DesktopTests(unittest.TestCase):
    def setUp(self):
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        from PySide6.QtWidgets import QApplication
        from mini_scanner import ui

        self.ui = ui
        self.app = QApplication.instance() or QApplication([])
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        with patch.object(ui.MiniWindow, "_check_updates"), patch.object(ui.AppUpdates, "automatic", return_value=None):
            self.window = ui.MiniWindow(Path(folder.name))
        self.addCleanup(self.window.deleteLater)
        self.addCleanup(self.window.close)

    def test_only_changed_cards_update_and_task_changes_still_display(self):
        window = self.window
        miner, zero = window.widgets["miner"], window.widgets["zero"]
        with patch.object(zero.track, "set_value") as unchanged:
            for task in ("First", "Second"):
                progress = scans.Progress("miner", "running", 30, 5, task)
                window._render(dict(window.last, miner=progress))
                self.assertIn(task, miner.now.text())
                self.assertIn(task, miner.now.accessibleName())
                self.assertEqual(miner.percent.text(), "30%")
            unchanged.assert_not_called()

    def test_download_progress_preserves_selection_and_refreshes_bundled_rows(self):
        window = self.window
        index = window.tool_keys.index("miner")
        window.tool_list.setCurrentRow(index)
        with patch.object(window.tools, "packs") as reread:
            window._update_result(self.ui.Update("app", "Mini Scanner", "downloading", "Test", 52, link="example"))
            reread.assert_not_called()
        self.assertEqual(window.tool_list.currentRow(), index)
        self.assertIn("Download 52%", window.tool_list.item(index).text())
        self.assertIn("Download 52%", window.tool_metadata["app"][1])
        self.assertEqual(window.tool_metadata["miner"][2], "example")
        self.assertNotIn("Download 52%", window.tool_metadata["zero"][1])

    def test_cancelling_scan_leaves_confirmed_guard_running_until_shutdown(self):
        window = self.window
        window.stop.set()
        window.guarded.add("fingerprint")
        item = {"exe": str(Path(__file__)), "pid": 42, "create_time": 100, "username": "tester"}
        with patch.object(self.ui.psutil, "Process") as process, \
                patch.object(self.ui, "process_data", return_value=([item], 0)), \
                patch.object(self.ui, "sha256_file", return_value="fingerprint"), \
                patch.object(self.ui, "stop_miner") as block:
            process.return_value.username.return_value = "tester"
            window._guard_work(frozenset(window.guarded))
            block.assert_called_once_with(item, expected_hash="fingerprint")
            window.guard_stop.set()
            window.last_guard_checks.clear()
            window._guard_work(frozenset(window.guarded))
            block.assert_called_once()


if __name__ == "__main__":
    unittest.main()
