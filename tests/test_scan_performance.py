"""Regression coverage for scan deadlines, file coverage, and osquery batching."""
import json
from pathlib import Path
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

from mini_scanner import project_scans, scans


class ScannerTests(unittest.TestCase):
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


if __name__ == "__main__":
    unittest.main()
