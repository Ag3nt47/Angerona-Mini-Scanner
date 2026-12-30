"""Offline desktop update recovery using only inert temporary payloads."""
import os
from pathlib import Path
import ssl
import tempfile
import threading
import unittest
from unittest.mock import Mock, call, patch
from urllib.error import HTTPError, URLError

from mini_scanner import VERSION, app_updates as updates
from mini_scanner.advanced import Asset
from mini_scanner.archives import tree_digest
from mini_scanner.storage import read_json, sha256_file, write_json

ASSET = "a" * 64


class UpdateRecovery(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.manager = updates.AppUpdates(self.root)
        self.manager.root.mkdir()
        self.stop = threading.Event()

    def test_retries_transient_failures_but_never_bad_certificates_or_digests(self):
        events = []
        with patch.object(self.stop, "wait", return_value=False) as pause, \
                patch.object(updates, "newest_release", side_effect=[
                    TimeoutError(), HTTPError("https://github.com", 503, "", None, None), None]):
            self.manager.check(events.append, self.stop)
            self.assertEqual(pause.call_args_list, [call(2), call(8)])
            self.assertEqual(events[-1].state, "current")
        for failure in (ValueError("bad digest"), URLError(ssl.SSLCertVerificationError())):
            with patch.object(updates, "newest_release", side_effect=failure) as lookup:
                with self.assertRaises(type(failure)):
                    self.manager.check(events.append, self.stop)
                lookup.assert_called_once()

    def test_stopping_during_backoff_does_not_download_again(self):
        with patch.object(self.stop, "wait", return_value=True), \
                patch.object(updates, "newest_release", side_effect=TimeoutError()) as lookup:
            self.manager.check(lambda _: None, self.stop)
            lookup.assert_called_once()

    def test_damaged_cached_binary_is_refetched_and_verified_then_reused(self):
        release = {"tag_name": "mini-scanner-v987.0.0"}
        asset = Asset(release["tag_name"], updates.WINDOWS_EXE, "", 3, ASSET)
        _, target = updates.payload_at(self.manager.root / ASSET, "exe")
        target.parent.mkdir()
        target.write_bytes(b"changed")
        write_json(self.manager.root / "pending.json", {
            "asset": ASSET, "version": "987.0.0", "tree": "b" * 64, "kind": "exe"})
        with patch.object(updates, "newest_release", return_value=release), \
                patch.object(updates, "release_asset", return_value=asset), \
                patch.object(updates.sys, "frozen", True, create=True), \
                patch.object(updates, "installation", side_effect=lambda file: ("exe", file)), \
                patch.object(updates, "elevated", return_value=False), \
                patch.object(updates.os, "access", return_value=True), \
                patch.object(updates, "_probe") as probe, \
                patch.object(updates, "fetch", side_effect=lambda _, path, *args: path.write_bytes(b"new")) as fetch:
            events = []
            self.manager.check(events.append, self.stop)
            self.manager.check(events.append, self.stop)
            probe.assert_called_once()
            fetch.assert_called_once()
            self.assertEqual(target.read_bytes(), b"new")
            self.assertEqual(self.manager.read_ready()["tree"], tree_digest(target))
            self.assertEqual(events[-1].state, "ready")

    def test_installed_probe_failure_restores_and_reopens_the_original(self):
        target = self.root / updates.WINDOWS_EXE
        target.write_bytes(b"old")
        _, binary = updates.payload_at(self.manager.root / ASSET, "exe")
        binary.parent.mkdir()
        binary.write_bytes(b"new")
        ready = {"kind": "exe", "tree": tree_digest(binary), "asset": ASSET, "version": VERSION}
        write_json(self.manager.root / "pending.json", ready)
        write_json(self.manager.root / "handoff.json", {"ready": ready, "target": str(target),
                   "old": sha256_file(target, 100), "started": 1, "pid": 1, "restart": True})

        def fail_probe(executable, *_):
            self.assertEqual(executable.read_bytes(), b"new")
            raise ValueError("probe failed")

        with patch.object(updates.sys, "executable", str(binary)), \
                patch.object(updates, "elevated", return_value=False), \
                patch.object(updates, "installation", side_effect=lambda file: ("exe", file)), \
                patch.object(updates.psutil, "Process", side_effect=updates.psutil.NoSuchProcess(1)), \
                patch.object(updates, "_probe", side_effect=fail_probe), \
                patch.object(updates, "reopen_app") as reopen:
            self.assertEqual(updates.apply_staged(self.root), 1)
            reopen.assert_called_once_with(target)
        self.assertEqual(target.read_bytes(), b"old")
        self.assertEqual(read_json(self.manager.root / "result.json")["message"], "probe failed")

    def test_failed_handoff_preserves_active_session(self):
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        from PySide6.QtWidgets import QApplication
        from mini_scanner import ui
        self.app = QApplication.instance() or QApplication([])
        with patch.object(ui.MiniWindow, "_check_updates"), patch.object(updates.AppUpdates, "schedule", return_value=False):
            window = ui.MiniWindow(self.root)
            try:
                window.restart_for_update = True
                event = Mock()
                window.closeEvent(event)
                event.ignore.assert_called_once()
                self.assertFalse(window.guard_stop.is_set())
                self.assertTrue(window.refresh.isActive())
                self.assertFalse(window.restart_for_update)
                self.assertIn("deferred", window.tool_summary.text())
            finally:
                window.close()
                window.deleteLater()
