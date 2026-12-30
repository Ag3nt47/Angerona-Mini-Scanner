"""Static scanner checks use only inert labels and temporary local files."""
from __future__ import annotations

import json
from pathlib import Path
import plistlib
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from mini_scanner import file_checks as checks, scans
from mini_scanner.response import respond_file, user_file


# Plain labels, not commands. The scanner must never launch an interpreter.
MINING = b"fixture labels = XMRig.EXE | stratum+tcp://fixture.invalid | PRIVATE"
BOT = b"fixture labels = Qakbot | bot_id | c2_endpoint | PRIVATE"


class FileChecks(unittest.TestCase):
    def setUp(self):
        fixture = tempfile.TemporaryDirectory()
        self.addCleanup(fixture.cleanup)
        self.home = Path(fixture.name).resolve()
        home = patch.object(Path, "home", return_value=self.home)
        home.start()
        self.addCleanup(home.stop)
        self.stop = threading.Event()
        self.progress = Mock()
        no_run = patch("subprocess.Popen", side_effect=AssertionError("No script may be run"))
        no_run.start()
        self.addCleanup(no_run.stop)

    def sample(self, name, payload):
        path = self.home / name
        path.parent.mkdir(exist_ok=True, parents=True)
        path.write_bytes(payload)
        return path

    def scripts(self, paths, gaps=0):
        inventory = SimpleNamespace(files=Mock(return_value=(paths, gaps)))
        result = checks.scan_scripts(self.progress, self.stop, inventory)
        inventory.files.assert_called_once_with()
        self.assertNotIn("PRIVATE", repr(result))
        return result

    def scheduled(self, *sources):
        with patch.object(checks, "_sources", return_value=sources):
            result = checks.scan_persistence(self.progress, self.stop, None)
        self.assertNotIn("PRIVATE", repr(result))
        return result

    def test_static_mining_and_bot_signals_match_only_inspected_bytes(self):
        first = self.sample("Downloads/a.PS1", MINING)
        second = self.sample("Desktop/b.py", BOT)
        result = self.scripts([first, second])
        self.assertEqual((result.state, result.report["checked"], result.report["matches"]), ("review", 2, 2))
        self.assertEqual(result.report["actionable"], 2)
        self.assertEqual([f.file for f in result.findings], [user_file(first), user_file(second)])
        self.assertTrue(all(f.tripwire and f.actionable for f in result.findings))
        self.assertTrue(first.exists() and second.exists())
        # Only explicit response to the same inert files may move/remove them.
        root = self.home / "review"
        root.mkdir()
        respond_file(result.findings[0].file, root, delete=False)
        receipt = next((root / "quarantine").glob("*/receipt.json"))
        self.assertEqual(json.loads(receipt.read_text())["original"], str(first))
        self.assertEqual(receipt.with_name("item.quarantined").read_bytes(), MINING)
        self.assertFalse(first.exists())
        respond_file(result.findings[1].file, root, delete=True)
        self.assertFalse(second.exists())

    def test_browser_and_ambiguous_indicators_are_review_only(self):
        files = [
            self.sample("Downloads/page.html", b"CoinHive.Anonymous PRIVATE"),
            self.sample("Desktop/app.mjs", MINING),
            self.sample("Downloads/other.sh", b"bot_id c2_endpoint PRIVATE"),
        ]
        result = self.scripts(files)
        self.assertEqual(result.report["matches"], 3)
        self.assertEqual(result.report["actionable"], 0)
        self.assertEqual([f.tripwire for f in result.findings], [False, True, False])
        self.assertTrue(all(not f.actionable and f.file is None for f in result.findings))

    def test_added_formats_are_review_only_and_keep_original_budget_priority(self):
        formats = ("jsx", "ts", "tsx", "mts", "cts", "vue", "svelte", "astro", "es6", "xhtml", "svg")
        added = [self.sample(f"Desktop/sample.{suffix.upper()}", MINING) for suffix in formats]
        with patch.object(checks, "user_file", side_effect=AssertionError("No response authority")):
            result = self.scripts(added)
        self.assertEqual((result.report["checked"], result.report["matches"]), (11, 11))
        self.assertTrue(all(not f.tripwire and not f.actionable and f.file is None for f in result.findings))
        old = self.sample("Desktop/example.sh", MINING)
        with patch.object(checks, "MAX_SCRIPTS", 1):
            result = self.scripts([*added, old])
        self.assertEqual(result.findings[0].file, user_file(old))
        self.assertEqual(result.report["gaps"], 11)

    def test_binary_transport_stream_is_a_gap_even_with_text_markers(self):
        media = self.sample("Downloads/movie.ts", b"G" + bytes(187) + MINING)
        result = self.scripts([media])
        self.assertEqual((result.state, result.report["checked"], result.report["gaps"]), ("limited", 0, 1))
        self.assertFalse(result.findings)

    def test_literal_filters_preserve_variants_and_boundaries(self):
        for name in ("CoinHive", "CryptoLoot", "Crypto-Loot"):
            self.assertTrue(checks._classify(name + " . USER stratum+tls://fixture.invalid", True, False)[2])
        for control in ("C2.Address", "CNC_host", "COMMAND-CONTROLendpoint"):
            self.assertTrue(checks._classify(control + " qbot bot_id", False, False)[2])
        for option in ("wallet", "coin", "algo", "pool", "rig-id", "donate-level"):
            self.assertIsNotNone(checks._classify("XMRig --" + option, False, False))
            self.assertIsNone(checks._classify("XMRig ô--" + option, False, False))
            self.assertIsNone(checks._classify("XMRig --" + option + "suffix", False, False))
        for name in scans.MINER_NAMES:
            self.assertIsNotNone(checks._classify(name.upper(), False, True))
            self.assertIsNone(checks._classify(name + "-docs", False, True))

    def test_expanded_budgets_count_overflow_and_still_check_the_last_item(self):
        # 192 x 32 KiB reaches exactly 6 MiB. One extra file exceeds the count.
        item = self.sample("Downloads/example.py", b" " * 32768)
        result = self.scripts([item] * 193)
        self.assertEqual((result.report["checked"], result.report["bytes"], result.report["gaps"]),
                         (192, 6 * 1024 * 1024, 1))
        launch = self.sample("crontab", b"ordinary")
        with patch.object(checks, "_entries", return_value=iter([launch] * 577)):
            result = self.scheduled(("cron", launch))
        self.assertEqual((result.report["checked"], result.report["gaps"]), (576, 1))

    def test_benign_files_comments_and_single_names_do_not_trigger(self):
        files = [
            self.sample("Downloads/notes.sh", b"# " + MINING),
            self.sample("Desktop/sample.py", b"bot_token PRIVATE"),
            self.sample("Desktop/document.ps1", b"XMRig.EXE"),
            self.sample("Desktop/sample.txt", BOT),
        ]
        result = self.scripts(files)
        self.assertEqual((result.state, result.report["checked"]), ("clear", 3))
        self.assertEqual(result.findings, [])

    def test_inventory_gaps_and_unavailable_files_remain_visible_with_a_match(self):
        paths = [
            self.sample("Downloads/a.py", b"x" * (checks.MAX_FILE + 1)),
            self.sample("Downloads/b.py", b"\x00\x81"),
            self.sample("Downloads/c.py", MINING),
            self.sample("outside.py", BOT),
            self.home / "Desktop/gone.ps1",
        ]
        result = self.scripts(paths, 2)
        self.assertEqual((result.state, result.report["matches"], result.report["gaps"]), ("review", 1, 6))
        self.assertIn("coverage gaps", result.message)

    def test_missing_scope_and_empty_existing_scope_are_distinct(self):
        self.assertEqual(checks.scan_scripts(self.progress, self.stop, None).state, "limited")
        self.assertEqual(self.scheduled(("cron", self.home / "unknown")).state, "limited")
        (self.home / "Downloads").mkdir()
        self.assertEqual(checks.scan_scripts(self.progress, self.stop, None).state, "clear")

    def test_bounded_reads_and_display(self):
        files = [self.sample(f"Downloads/{i}.bat", MINING) for i in range(4)]
        with patch.object(checks, "MAX_TOTAL", len(MINING)), patch.object(checks, "MAX_SCRIPTS", 3):
            result = self.scripts(files)
        self.assertEqual(result.report["bytes"], len(MINING))
        self.assertEqual(result.report["gaps"], 3)
        with patch.object(checks, "MAX_FINDINGS", 1):
            result = self.scripts(files)
        self.assertEqual((len(result.findings), result.report["matches"], result.report["gaps"]), (1, 4, 3))

    def test_changed_content_cannot_grant_response_authority(self):
        item = self.sample("Downloads/a.py", BOT)

        def replacement(path):
            path.write_bytes(b"ordinary content")
            return user_file(path)

        with patch.object(checks, "user_file", side_effect=replacement):
            finding = self.scripts([item]).findings[0]
        self.assertFalse(finding.actionable)
        self.assertIsNone(finding.file)
        self.assertEqual(item.read_bytes(), b"ordinary content")

    def test_pre_cancelled_work_does_not_consult_inventory_or_schedules(self):
        self.stop.set()
        tools = SimpleNamespace(files=Mock())
        for scan in (checks.scan_scripts, checks.scan_persistence):
            with self.assertRaises(scans.Cancelled):
                scan(self.progress, self.stop, tools)
        tools.files.assert_not_called()

    def test_windows_task_uses_only_action_data_and_reports_unsupported_entries(self):
        root = self.home / "Tasks"
        template = ('<Task xmlns="urn:fixture"><Description>{}</Description>'
                    '<Actions><Exec><Command>fixture</Command><Arguments>{}</Arguments></Exec></Actions></Task>')
        self.sample("Tasks/Folder/Match", template.format("", MINING.decode()).encode("utf-16"))
        self.sample("Tasks/Inert", template.format(MINING.decode(), "").encode())
        self.sample("Tasks/Incomplete", b"<Task><Actions/></Task>")
        self.sample("Tasks/Invalid", b"<Task")
        self.sample("Tasks/Private", b"<!DOCTYPE Task><Task/>")
        result = self.scheduled(("task", root))
        self.assertEqual((result.report["checked"], result.report["gaps"]), (2, 3))
        self.assertEqual(len(result.findings), 1)
        self.assertTrue(result.findings[0].tripwire)
        self.assertIsNone(result.findings[0].file)

    def test_distinct_launch_entries_do_not_combine_to_grant_actions(self):
        service = self.sample(".config/systemd/user/a.service", b"ExecStart=XMRig\nExecStop=stratum://fixture.invalid")
        cron = self.sample("crontab", b"bot_id\nc2_server")
        result = self.scheduled(("service", service.parent), ("cron", cron))
        self.assertEqual(result.report["matches"], 1)
        self.assertFalse(result.findings[0].actionable)
        self.assertFalse(result.findings[0].tripwire)

    def test_task_with_unavailable_actions_retains_hits_and_gaps(self):
        task = b"<Task><Actions><Exec><Command>" + MINING + b"</Command></Exec><Other/></Actions></Task>"
        sample = self.sample("Tasks/Partial", task)
        result = self.scheduled(("task", sample.parent))
        self.assertEqual((result.state, result.report["gaps"], result.report["matches"]), ("review", 1, 1))

    def test_macos_binary_and_xml_launch_items(self):
        folder = self.home / "Library/LaunchAgents"
        self.sample("Library/LaunchAgents/a.plist", plistlib.dumps({
            "ProgramArguments": ["fixture", BOT.decode()]}, fmt=plistlib.FMT_BINARY))
        self.sample("Library/LaunchAgents/b.plist", plistlib.dumps({"Program": "/tmp/fixture"}))
        self.sample("Library/LaunchAgents/c.plist", plistlib.dumps({"ProgramArguments": "invalid"}))
        result = self.scheduled(("plist", folder))
        self.assertEqual((result.report["checked"], result.report["matches"], result.report["gaps"]), (2, 2, 1))
        self.assertEqual(result.report["actionable"], 1)

    def test_linux_schedule_and_user_launch_definitions(self):
        cron = self.sample("crontab", b"fixture path /tmp/fixture PRIVATE")
        service = self.sample(".config/systemd/user/a.service", b"ExecStart=" + MINING)
        desktop = self.sample(".config/autostart/b.desktop", b"Description=" + MINING + b"\nExec=/usr/bin/example")
        result = self.scheduled(("cron", cron), ("service", service.parent), ("service", desktop.parent))
        self.assertEqual(result.report["checked"], 3)
        self.assertEqual(result.report["matches"], 2)
        self.assertFalse(result.findings[0].tripwire)
        self.assertFalse(result.findings[0].actionable)
        self.assertEqual(result.findings[1].file, user_file(service))

    def test_scheduled_file_and_directory_limits_never_return_clear(self):
        directory = self.home / "cron.d"
        for index in range(3):
            self.sample(f"cron.d/{index}", b"benign text")
        for key in ("MAX_ENTRIES", "MAX_LAUNCH"):
            with patch.object(checks, key, 1):
                result = self.scheduled(("cron", directory))
            self.assertEqual((result.state, result.report["checked"], result.report["gaps"]), ("limited", 1, 1))

    def test_platform_selection_uses_the_native_sources(self):
        for win, mac, expected in ((True, False, {"task", "script"}), (False, True, {"plist"}),
                                   (False, False, {"cron", "service"})):
            with patch.object(scans, "WINDOWS", win), patch.object(scans, "MAC", mac):
                self.assertEqual({kind for kind, _ in checks._sources()}, expected)


if __name__ == "__main__":
    unittest.main()
