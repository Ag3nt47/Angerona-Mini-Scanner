"""Temporary ordinary files and simulated process snapshots only."""
from pathlib import Path
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from mini_scanner import response, scans, storage, verification as verify


class VerificationTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.home = Path(temp.name).resolve()
        self.root = self.home / "fixture-data"
        self.root.mkdir()
        self.path = self.home / "Downloads/sample.txt"
        self.path.parent.mkdir()
        self.path.write_bytes(b"ordinary file")
        self.ledger = self.root / "verification.json"
        self.stop = threading.Event()
        self.progress = Mock()
        home = patch.object(Path, "home", return_value=self.home)
        home.start()
        self.addCleanup(home.stop)
        process = patch.object(verify.psutil, "Process", return_value=SimpleNamespace(username=lambda: "owner"))
        process.start()
        self.addCleanup(process.stop)
        self.source = dict(username="owner", pid=123, create_time=12, exe=str(self.path),
                           name="PRIVATE", cmdline=["PRIVATE"])
        self.finding = scans.Finding("PRIVATE", "PRIVATE", process=self.source,
                                     file=response.user_file(self.path))
        self.assertIsNotNone(self.finding.file)
        self.processes = Mock(return_value=([dict(self.source)], 0))
        self.tools = SimpleNamespace(root=self.root / "tools", processes=self.processes)

    def scan(self):
        return verify.scan_verification(self.progress, self.stop, self.tools)

    def test_no_record_never_reports_success_or_collects_processes(self):
        result = self.scan()
        self.assertEqual((result.state, result.report["receipts"], result.report["gaps"]), ("limited", 0, 0))
        self.assertFalse(self.ledger.exists())
        self.processes.assert_not_called()
        with self.assertRaises(ValueError):
            verify.record_action(self.root, "isolate", scans.Finding("unknown", ""))
        self.assertFalse(self.ledger.exists())

    def test_real_file_actions_absence_return_and_change(self):
        for action in ("isolate", "delete"):
            with self.subTest(action=action):
                self.path.write_bytes(b"ordinary file")
                item = scans.Finding("PRIVATE", "PRIVATE", file=response.user_file(self.path))
                response.respond_file(item.file, self.root, delete=action == "delete")
                verify.record_action(self.root, action, item)
                result = self.scan()
                self.assertEqual((result.state, result.report["absent"]), ("clear", 1))
                self.assertNotIn(str(self.home), self.ledger.read_text())
                self.assertNotIn("PRIVATE", self.ledger.read_text())
                self.path.write_bytes(b"ordinary file")
                result = self.scan()
                self.assertEqual((result.state, result.report["returned"]), ("review", 1))
                row, = result.findings
                self.assertTrue(row.tripwire)
                self.assertFalse(row.actionable)
                self.assertIsNone(row.file)
                self.assertEqual(row.path, str(self.path))
                self.path.write_bytes(b"different file")
                result = self.scan()
                self.assertEqual((result.state, result.report["changed"]), ("review", 1))
                self.assertFalse(result.findings[0].tripwire)
                self.assertEqual(self.path.read_bytes(), b"different file")
        self.processes.assert_not_called()

    def test_shared_snapshot_same_user_and_no_old_pid_or_private_data(self):
        verify.record_action(self.root, "block", self.finding, fingerprint=self.finding.file.digest)
        text = self.ledger.read_text()
        for private in (self.path.name, "PRIVATE", "owner", "pid", "create_time"):
            self.assertNotIn(private, text)
        self.processes.return_value = ([dict(self.source, pid=789)], 0)
        result = self.scan()
        self.processes.assert_called_once_with()
        self.assertEqual((result.state, result.report["returned"]), ("review", 1))
        row, = result.findings
        self.assertTrue(row.tripwire)
        self.assertFalse(row.actionable)
        self.assertIsNone(row.process)
        self.assertIsNone(row.pid)
        self.processes.return_value = ([dict(self.source, username="other"),
                                       dict(self.source, exe=str(self.path.parent / "other"))], 0)
        result = self.scan()
        self.assertEqual((result.state, result.report["absent"]), ("clear", 1))

    def test_path_only_process_recurrence_and_fresh_scan(self):
        item = scans.Finding("PRIVATE", "", process=self.source)
        verify.record_action(self.root, "kill", item)
        ordinary_tools = scans.Tools(self.root)
        with patch.object(scans, "process_data", return_value=([self.source], 0)) as collect:
            result = verify.scan_verification(self.progress, self.stop, ordinary_tools)
        collect.assert_called_once_with(self.stop)
        self.assertEqual((result.state, result.report["observed"], result.report["gaps"]), ("review", 1, 1))
        self.assertFalse(result.findings[0].tripwire)
        self.assertFalse(result.findings[0].actionable)

    def test_unreadable_or_empty_process_inventory_is_incomplete(self):
        verify.record_action(self.root, "kill", self.finding)
        for inventory in (([], 0), ([dict(self.source, exe="")], 0),
                          ([dict(self.source, username=None)], 0), ([], 2)):
            self.processes.return_value = inventory
            result = self.scan()
            self.assertEqual((result.state, result.report["gaps"], result.report["absent"]), ("limited", 1, 0))
        self.processes.side_effect = PermissionError()
        self.assertEqual(self.scan().state, "limited")

    def test_coexisting_actions_keep_results_and_incomplete_evidence(self):
        verify.record_action(self.root, "kill", self.finding)
        verify.record_action(self.root, "delete", self.finding)
        self.processes.return_value = ([], 1)
        result = self.scan()
        self.assertEqual((result.state, result.report["receipts"], result.report["returned"],
                          result.report["gaps"]), ("review", 2, 1, 1))

    def test_edited_or_unreadable_history_cannot_initiate_a_file_read(self):
        verify.record_action(self.root, "delete", self.finding)
        data = storage.read_json(self.ledger)
        for target in ("../other", "Documents/other", str(self.path), "Desktop/../../other"):
            data["targets"][0]["target"] = target
            storage.write_json(self.ledger, data)
            with patch.object(verify, "user_file") as check:
                result = self.scan()
            self.assertEqual((result.state, result.report["receipts"], result.report["gaps"]), ("limited", 0, 1))
            check.assert_not_called()
        self.ledger.write_bytes(b"incomplete")
        self.assertEqual(self.scan().state, "limited")
        with self.assertRaises(ValueError):
            verify.record_action(self.root, "delete", self.finding)
        self.assertEqual(self.ledger.read_bytes(), b"incomplete")

    def test_unverified_parent_and_file_budget_never_go_clear(self):
        verify.record_action(self.root, "delete", self.finding)
        with patch.object(verify, "MAX_FILE", 1), patch.object(verify, "user_file") as read:
            self.assertEqual(self.scan().state, "limited")
            read.assert_not_called()
        with patch.object(verify, "VERIFY_SECONDS", 0):
            self.assertEqual(self.scan().state, "limited")
        self.path.parent.rename(self.home / "different")
        self.assertEqual(self.scan().state, "limited")

    def test_same_target_replaces_older_record_and_history_is_bounded(self):
        with patch.object(verify, "MAX_TARGETS", 2):
            for name in ("first", "second", "third", "second"):
                item = scans.Finding("PRIVATE", "", process=dict(self.source, exe=str(self.home / name)))
                verify.record_action(self.root, "kill", item)
            report = self.scan().report
        self.assertEqual((report["receipts"], report["dropped"]), (2, 1))
        self.processes.assert_called_once()

    def test_linked_locations_are_never_read_or_marked_absent(self):
        verify.record_action(self.root, "delete", self.finding)
        other = self.home / "different"
        self.path.parent.rename(other)
        try:
            self.path.parent.symlink_to(other, target_is_directory=True)
        except OSError:
            self.skipTest("Directory links unavailable in this environment.")
        with patch.object(verify, "user_file") as inspect:
            result = self.scan()
            self.assertEqual((result.state, result.report["absent"]), ("limited", 0))
            inspect.assert_not_called()

    def test_review_only_finding_cannot_seed_an_action(self):
        item = scans.Finding("review", "", actionable=False, file=self.finding.file)
        with self.assertRaisesRegex(ValueError, "Review-only"):
            verify.record_action(self.root, "delete", item)
        self.assertFalse(self.ledger.exists())

    def test_cancellation_skips_record_checks(self):
        verify.record_action(self.root, "kill", self.finding)
        self.stop.set()
        with self.assertRaises(scans.Cancelled):
            self.scan()
        self.processes.assert_not_called()


if __name__ == "__main__":
    unittest.main()
