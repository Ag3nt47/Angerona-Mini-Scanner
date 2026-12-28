"""Exercise the actual Qt review controls with inert files and simulated processes."""
from concurrent.futures import Future
from dataclasses import replace
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
from PySide6.QtWidgets import QApplication, QDialog, QMessageBox, QPushButton, QWidget

from mini_scanner import response, review, scans, storage, verification

YES = QMessageBox.StandardButton.Yes
NO = QMessageBox.StandardButton.No


def immediate(work):
    future = Future()
    future.set_result(work())
    return future


class ConfirmedResponse(unittest.TestCase):
    def setUp(self):
        self.app = QApplication.instance() or QApplication([])
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name).resolve()
        self.root = self.home / "state"
        self.root.mkdir()
        self.ledger = self.root / "verification.json"
        self.folder = self.home / "Downloads"
        self.folder.mkdir()
        owner = self.owner = QWidget()
        self.addCleanup(owner.deleteLater)
        owner.root = self.root
        owner.widgets = {}
        owner.scanning = False
        owner.workers = SimpleNamespace(submit=Mock(side_effect=immediate))
        owner._activity, owner._verification_result = Mock(), Mock()
        owner.guard_timer, owner.last_guard_checks, owner.guarded = Mock(), {"previous"}, set()
        owner.responded_files, owner.responded_processes = set(), set()
        inventory = Mock(return_value=([dict(username="tester", exe=str(self.home / "unrelated"))], 0))
        owner.tools = SimpleNamespace(root=self.root / "tools", processes=inventory)
        self.stop = Mock()
        for switch in (
                patch.object(Path, "home", return_value=self.home),
                patch.object(review, "elevated", return_value=False),
                patch.object(review, "stop_miner", self.stop),
                patch.object(verification.psutil, "Process", return_value=SimpleNamespace(username=lambda: "tester")),
                patch.object(scans, "process_data", side_effect=AssertionError("No live process inventory"))):
            switch.start()
            self.addCleanup(switch.stop)

    def row(self, key):
        filename = {"botnet": "qakbot.exe", "behavior": "xmrig.exe", "bandwidth": "packetstream.exe",
                    "miner": "xmrig.exe"}.get(key, key + ".txt")
        path = self.folder / filename
        path.write_bytes(b"inert fixture data")
        file = response.user_file(path)
        self.assertIsNotNone(file)
        process = None
        if key in {"miner", "botnet", "behavior", "bandwidth"}:
            process = dict(username="tester", create_time=321, pid=900123, exe=str(path), name=filename)
        return key, key.title(), scans.Finding(
            "Local review", "Synthetic result", process=process, file=file, tripwire=True,
            path=str(path), pid=process["pid"] if process else None)

    def dialog(self, row):
        view = review.ReviewDialog(self.owner, "Review", [row])
        self.addCleanup(view.deleteLater)
        return view

    def choose(self, view, name, *answers):
        with patch.object(QMessageBox, "question", side_effect=answers) as ask:
            view.buttons[name].click()
        self.assertEqual(ask.call_count, len(answers))
        for call in ask.call_args_list:
            self.assertEqual(call.args[-1], NO)
        return ask

    def receipt(self, action):
        entry, = storage.read_json(self.ledger)["targets"]
        self.assertEqual(entry["action"], action)
        self.owner._verification_result.assert_called_once()
        result, = self.owner._verification_result.call_args.args
        self.assertEqual(result.report["receipts"], 1)
        self.assertIn(result.message, self.view.status.text())
        return entry, result

    def test_activity_requires_matching_identity_no_bulk_and_current_scan(self):
        for key in ("behavior", "botnet", "bandwidth"):
            row = self.row(key)
            item = row[2]
            view = self.dialog(row)
            self.assertTrue(view.buttons["Kill process"].isEnabled())
            self.assertTrue(view.buttons["Block miner"].isEnabled())
            self.assertFalse(view.buttons["Kill / remove all…"].isEnabled())
            for invalid in (
                    replace(item, tripwire=False), replace(item, file=None), replace(item, pid=1),
                    replace(item, process=dict(item.process, name="other")),
                    replace(item, process=dict(item.process, exe=str(self.home / "other"))),
                    replace(item, process=dict(item.process, create_time=None))):
                for action in ("kill", "block"):
                    self.assertFalse(view._eligible((key, row[1], invalid), action))
            self.owner.scanning = True
            view._refresh()
            self.choose(view, "Kill process")
            self.choose(view, "Isolate file")
            self.owner.scanning = False
            with patch.object(review, "elevated", return_value=True):
                view._refresh()
                self.choose(view, "Block miner")
        self.stop.assert_not_called()
        self.owner.workers.submit.assert_not_called()

    def test_declining_either_prompt_cannot_act_on_program_or_file(self):
        row = self.row("botnet")
        view = self.dialog(row)
        for name in ("Kill process", "Block miner", "Isolate file", "Delete file"):
            first = self.choose(view, name, NO)
            self.assertIn("unauthorized", first.call_args.args[2])
            self.choose(view, name, YES, NO)
        self.assertTrue(row[2].file.path.is_file())
        self.assertFalse(self.ledger.exists())
        self.stop.assert_not_called()
        self.owner.workers.submit.assert_not_called()
        self.owner.guard_timer.start.assert_not_called()

    def test_kill_revalidates_fingerprint_records_receipt_and_does_not_arm_watch(self):
        row = self.row("behavior")
        item = row[2]
        self.view = self.dialog(row)
        self.choose(self.view, "Kill process", YES, YES)
        self.stop.assert_called_once_with(item.process, expected_hash=item.file.digest, force=True)
        entry, result = self.receipt("kill")
        self.assertEqual(entry["sha256"], item.file.digest)
        self.assertNotIn(str(self.home), str(entry))
        self.assertEqual((result.state, result.report["absent"]), ("clear", 1))
        self.assertFalse(self.owner.guarded)
        self.owner.guard_timer.start.assert_not_called()
        self.assertFalse(self.view.buttons["Kill process"].isEnabled())

    def test_block_arms_only_exact_fingerprint_and_marks_observed_return(self):
        row = self.row("bandwidth")
        item = row[2]
        self.owner.tools.processes.return_value = ([dict(item.process)], 0)
        self.view = self.dialog(row)
        self.assertEqual(self.view.buttons["Block miner"].text(), "Block executable")
        self.choose(self.view, "Block miner", YES, YES)
        self.stop.assert_called_once_with(item.process, expected_hash=item.file.digest, force=False)
        entry, result = self.receipt("block")
        self.assertEqual(entry["sha256"], item.file.digest)
        self.assertEqual((result.state, result.report["returned"]), ("review", 1))
        self.assertFalse(result.findings[0].actionable)
        self.assertEqual(self.owner.guarded, {item.file.digest})
        self.assertFalse(self.owner.last_guard_checks)
        self.owner.guard_timer.start.assert_called_once()
        self.assertFalse(self.view.buttons["Block miner"].isEnabled())

    def test_changed_file_cannot_be_stopped_blocked_or_moved(self):
        row = self.row("botnet")
        view = self.dialog(row)
        row[2].file.path.write_bytes(b"new identity")
        for name in ("Kill process", "Block miner", "Delete file", "Isolate file"):
            self.choose(view, name, YES, YES)
            self.assertIn("changed", view.detail.toPlainText().lower())
        self.stop.assert_not_called()
        self.assertEqual(row[2].file.path.read_bytes(), b"new identity")
        self.assertFalse(self.ledger.exists())
        self.owner._verification_result.assert_not_called()
        self.owner.guard_timer.start.assert_not_called()

    def test_failed_stop_never_claims_verification_or_activates_the_guard(self):
        row = self.row("botnet")
        view = self.dialog(row)
        self.stop.side_effect = ValueError("Synthetic process is no longer current")
        self.choose(view, "Block miner", YES, YES)
        self.assertIn("no longer current", view.detail.toPlainText())
        self.assertFalse(self.owner.guarded or self.owner.responded_processes)
        self.assertFalse(self.ledger.exists())
        self.owner._verification_result.assert_not_called()
        self.owner.guard_timer.start.assert_not_called()

    def test_confirmed_quarantine_and_post_action_verification(self):
        row = self.row("scripts")
        self.view = self.dialog(row)
        self.choose(self.view, "Isolate file", NO)
        self.assertTrue(row[2].file.path.exists())
        self.choose(self.view, "Isolate file", YES)
        entry, result = self.receipt("isolate")
        copy, = (self.root / "quarantine").glob("*/item.quarantined")
        self.assertEqual(copy.read_bytes(), b"inert fixture data")
        self.assertEqual(entry["sha256"], row[2].file.digest)
        self.assertFalse(row[2].file.path.exists())
        self.assertEqual((result.state, result.report["absent"]), ("clear", 1))
        self.assertFalse(self.view.buttons["Delete file"].isEnabled())
        self.owner.tools.processes.assert_not_called()

    def test_confirmed_delete_and_post_action_verification(self):
        row = self.row("persistence")
        self.view = self.dialog(row)
        self.choose(self.view, "Delete file", YES)
        entry, result = self.receipt("delete")
        self.assertEqual(entry["sha256"], row[2].file.digest)
        self.assertFalse((self.root / "quarantine").exists())
        self.assertFalse(row[2].file.path.exists())
        self.assertEqual((result.state, result.report["absent"]), ("clear", 1))
        self.owner.guard_timer.start.assert_not_called()

    def test_saved_findings_are_evidence_only_until_a_fresh_scan(self):
        fresh = {key: self.row(key)[2] for key in ("scripts", "persistence", "botnet", "behavior", "bandwidth")}
        states = {key: scans.Progress(key, "review", 100, 100, "Review",
                                       scans.Result("review", "Fixture", [item]))
                  for key, item in fresh.items()}
        scanners = [scanner for scanner in scans.BUILTINS if scanner.key in fresh]
        scans.store_review(self.root, scanners, states)
        _, restored, _ = scans.load_review(self.root)
        self.assertEqual(set(restored), set(fresh))
        for key, state in restored.items():
            item, = state.result.findings
            self.assertEqual(item.path, fresh[key].path)
            self.assertFalse(item.actionable)
            self.assertIsNone(item.file)
            self.assertIsNone(item.process)
            view = self.dialog((key, key, item))
            for name in ("Kill process", "Block miner", "Isolate file", "Delete file", "Kill / remove all…"):
                self.assertFalse(view.buttons[name].isEnabled())
        self.stop.assert_not_called()
        self.owner.workers.submit.assert_not_called()

    def test_starting_scan_while_confirming_cancels_response(self):
        row = self.row("scripts")
        view = self.dialog(row)

        def scan_started(*args):
            self.owner.scanning = True
            return YES

        with patch.object(QMessageBox, "question", side_effect=scan_started) as prompt:
            view.buttons["Delete file"].click()
        prompt.assert_called_once()
        self.assertTrue(row[2].file.path.exists())
        self.assertFalse(self.ledger.exists())
        self.owner.workers.submit.assert_not_called()

    def test_bulk_excludes_activity_rows_and_rechecks_after_confirmation(self):
        script = self.row("scripts")
        activity = self.row("botnet")
        view = review.ReviewDialog(self.owner, "Review", [activity, script, script])
        self.addCleanup(view.deleteLater)

        def isolate(options):
            buttons = [b for b in options.findChildren(QPushButton) if b.text().startswith("Isolate eligible files")]
            self.assertEqual(len(buttons), 1)
            self.assertIn("(1)", buttons[0].text())
            buttons[0].click()
            return options.result()

        def begin_scan(*args):
            self.owner.scanning = True
            return YES

        with patch.object(QDialog, "exec", isolate), patch.object(QMessageBox, "question", side_effect=begin_scan):
            view._bulk()
        self.owner.workers.submit.assert_not_called()
        self.assertTrue(script[2].file.path.exists())
        self.owner.scanning = False
        with patch.object(QDialog, "exec", isolate), patch.object(QMessageBox, "question", return_value=YES):
            view._bulk()
        self.assertFalse(script[2].file.path.exists())
        self.assertTrue(activity[2].file.path.exists())
        self.stop.assert_not_called()
        self.owner.workers.submit.assert_called_once()

    def test_failed_recording_cannot_verify_using_an_older_success(self):
        old = self.row("scripts")[2]
        response.respond_file(old.file, self.root, delete=True)
        verification.record_action(self.root, "delete", old)
        previous = self.ledger.read_bytes()
        row = self.row("persistence")
        view = self.dialog(row)
        with (patch.object(review, "record_action", side_effect=OSError("write failed")),
              patch.object(review, "scan_verification") as recheck):
            self.choose(view, "Delete file", YES)
        self.assertFalse(row[2].file.path.exists())
        self.assertEqual(self.ledger.read_bytes(), previous)
        recheck.assert_not_called()
        self.owner._verification_result.assert_called_once()
        result, = self.owner._verification_result.call_args.args
        self.assertEqual((result.state, result.report["gaps"]), ("limited", 1))
        self.assertIn(result.message, view.status.text())

    def test_review_only_results_offer_no_response_even_with_matching_metadata(self):
        key, title, item = self.row("behavior")
        view = self.dialog((key, title, replace(item, actionable=False)))
        for name in ("Kill process", "Block miner", "Isolate file", "Delete file", "Kill / remove all…"):
            self.assertFalse(view.buttons[name].isEnabled())
            self.choose(view, name)
        self.stop.assert_not_called()
        self.owner.workers.submit.assert_not_called()


if __name__ == "__main__":
    unittest.main()
