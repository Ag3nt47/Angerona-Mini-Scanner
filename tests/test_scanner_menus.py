"""Regression coverage for the Zero Breach workspace limit and per-scanner report menus."""
import json
import os
from pathlib import Path
import re
import tempfile
import threading
import unittest
from unittest.mock import patch

from mini_scanner import scanner_menus, scans
from mini_scanner.scans import BUILTINS, Finding, Progress, Result, Scanner

ENGINE = Path(scans.__file__).resolve().parent / "assets/zero_breach/engine.py"


def zero_document(**changes):
    doc = {
        "schema_version": "1.6", "scan_state": "completed", "doctrine_line": "No known indicators were found.",
        "verdict": {"status": "NO_KNOWN_INDICATORS", "gaps": []},
        "ioc_set": {"count": 3122, "age_days": 4, "stale": False,
                    "families": {"Paragon Graphite": 23, "Intellexa Predator": 117, "NetWire": 12}},
        "modules": {
            "browser": {"status": "CLEAN", "hits": [], "notes": [],
                        "checks": [{"name": "chrome:history", "ran": True, "reason": ""}]},
            "wifi-settings": {"status": "UNKNOWN", "hits": [], "notes": [],
                              "checks": [{"name": "wifi-settings", "ran": False, "reason": "nmcli is not available"}]},
        },
        "doors": [{"door": "disk", "state": "open", "severity": "high", "title": "The system disk is not encrypted",
                   "why": "Everything on it can be read.", "fix": "Turn on disk encryption."},
                  {"door": "remote", "state": "closed", "severity": "medium", "title": "No remote-access software"}],
        "worth_a_look": [{"what": "A root certificate was added", "location": "/etc/ssl", "usual_reason": "Often a VPN."}],
        "must_relay": [{"id": "gaps", "text": "Some checks could not run (listed under not_checked)."}],
        "next_steps": [{"id": "update-indicators", "text": "Run --update to refresh downloaded sources.", "links": []},
                       {"id": "targeted-concern", "text": "Seek expert help.", "links": ["https://www.accessnow.org/help/"]}],
        "timeline": [], "correlations": [], "scope": {"scan_type": "default"},
    }
    doc.update(changes)
    return doc


class ZeroWorkspaceTests(unittest.TestCase):
    def test_workspace_limit_holds_the_largest_browser_snapshot_the_engine_takes(self):
        # The engine copies a locked browser database of up to this size into
        # the workspace. A smaller workspace limit ends the scan on an ordinary
        # large History database ("exceeded its temporary storage budget").
        source = ENGINE.read_text(encoding="utf-8", errors="replace")
        snapshot = re.search(r"^_MAX_SNAPSHOT_BYTES = ([0-9 *]+)$", source, re.MULTILINE)
        self.assertIsNotNone(snapshot)
        largest = 1
        for factor in snapshot[1].split("*"):
            largest *= int(factor)
        self.assertGreaterEqual(scans.ZERO_WORKSPACE_BUDGET, largest + 512 * 1024 ** 2)
        self.assertLess(scans.ZERO_WORKSPACE_BUDGET, scans.ZERO_FREE_SPACE)

    def test_scan_uses_the_workspace_limit_and_the_free_space_requirement(self):
        calls = {}

        def command(argv, stop, **options):
            calls.update(options)
            raise TimeoutError

        tools = type("Tools", (), {"root": Path(tempfile.gettempdir()) / "tools",
                                   "zero_engine": lambda self: (ENGINE, "3.0.2")})()
        with tempfile.TemporaryDirectory() as folder, patch.object(scans, "elevated", return_value=False), \
                patch.object(scans, "scratch_dir", lambda kind, root: tempfile.TemporaryDirectory(dir=folder)), \
                patch.object(scans, "command", command):
            result = scans.scan_zero(lambda *_: None, threading.Event(), tools)
        self.assertEqual(result.state, "limited")
        self.assertEqual(calls["budget"], scans.ZERO_WORKSPACE_BUDGET)


class ZeroMenuTests(unittest.TestCase):
    scanner = BUILTINS[0]

    def menu(self, state, findings=(), counts=(0, 0, 0), **changes):
        report = scans.zero_report(zero_document(**changes), list(counts))
        result = Result(state, "message", list(findings), report)
        return scanner_menus.menu_for(self.scanner, Progress("zero", state, 100, 100, "task", result))

    def test_clear_scan_answers_the_question_without_promising_a_clean_device(self):
        menu = self.menu("clear")
        self.assertEqual(menu.question, "Have I been spied on?")
        self.assertEqual(menu.tone, scanner_menus.GOOD)
        self.assertIn("No known spyware indicators found", menu.headline)
        self.assertIn("not a clean bill of health", menu.summary)
        self.assertTrue(any("zero-click" in item for item in menu.reveals))
        titles = [section.title for section in menu.sections]
        self.assertEqual(titles[:3], ["Signs of spying", "Spyware it looked for", "Where it looked"])
        families = next(section for section in menu.sections if section.title == "Spyware it looked for")
        mercenary = next(row for row in families.rows if "zero-click" in row.label)
        self.assertEqual(mercenary.value, "Intellexa Predator, Paragon Graphite")
        self.assertEqual(menu.links, scanner_menus.HELP_LINKS)

    def test_matches_are_evidence_to_review_and_are_listed_first(self):
        finding = Finding("Finding · bad.example", "browser · visited", path="/home/user/History")
        menu = self.menu("review", [finding], (1, 2, 0))
        self.assertEqual((menu.headline, menu.tone, menu.findings),
                         ("Possible spyware evidence found", scanner_menus.BAD, 1))
        self.assertIn("not proof", menu.summary)
        self.assertEqual(menu.sections[1].title, "Matches to review")
        self.assertEqual(menu.sections[0].rows[0].value, "1")

    def test_unchecked_places_are_never_shown_as_clean(self):
        menu = self.menu("limited", verdict={"status": "NO_KNOWN_INDICATORS_WITH_GAPS",
                                             "gaps": ["wifi-settings: nmcli is not available"]})
        self.assertEqual(menu.tone, scanner_menus.WARN)
        looked = next(section for section in menu.sections if section.title == "Where it looked")
        wifi = next(row for row in looked.rows if row.label == "Saved Wi-Fi settings")
        self.assertTrue(wifi.value.startswith("Not checked"))
        self.assertEqual(wifi.tone, scanner_menus.WARN)
        self.assertIn("Could not be checked", [section.title for section in menu.sections])
        doors = next(section for section in menu.sections if section.title == "Doors left open")
        self.assertEqual((doors.rows[0].label, doors.rows[0].tone), ("The system disk is not encrypted", scanner_menus.BAD))
        self.assertEqual(doors.rows[-1].label, "1 door already closed")

    def test_engine_command_line_advice_is_reworded_for_the_app(self):
        advice = self.menu("clear").sections[-1]
        text = " ".join(row.label for row in advice.rows)
        self.assertNotIn("--update", text)
        self.assertNotIn("not_checked", text)
        self.assertIn("Tools & updates", text)
        self.assertIn("Seek expert help.", text)

    def test_text_from_the_scanned_device_is_bounded_plain_text(self):
        hostile = "<b>evil</b>\n\x1b[31m" + "x" * 5000
        report = scans.zero_report(zero_document(doors=[{"state": "open", "title": hostile, "severity": "high"}],
                                                 worth_a_look=[{"what": hostile}], doctrine_line=hostile), [0, 0, 0])
        for value in (report["doors"][0]["title"], report["leads"][0]["what"], report["doctrine"]):
            self.assertLessEqual(len(value), 320)
            self.assertNotIn("\n", value)
            self.assertNotIn("\x1b", value)

    def test_an_unreadable_report_never_fails_the_scan(self):
        self.assertEqual(scans.zero_report({"modules": "broken", "verdict": 5}, [0, 0, 0])["kind"], "zero")
        menu = scanner_menus.menu_for(self.scanner, Progress("zero", "clear", 100, 100, "t",
                                                             Result("clear", "Done", [], {"modules": 7, "doors": "x"})))
        self.assertTrue(menu.headline)


class ScannerMenuTests(unittest.TestCase):
    def test_every_scanner_has_its_own_question_and_menu(self):
        keys = [scanner.key for scanner in BUILTINS] + ["yara", "clam", "gitleaks", "osv", "osquery", "hayabusa", "lynis"]
        self.assertEqual(set(keys), set(scanner_menus.MENUS))
        questions = set()
        for key in [*keys, "pack-example"]:
            scanner = Scanner(key, key.title(), "detail", "box")
            for state, result in (("waiting", None), ("error", Result("error", "The engine stopped.")),
                                  ("clear", Result("clear", "Nothing found.")),
                                  ("review", Result("review", "1 to review", [Finding("Title", "Detail", pid=7)]))):
                menu = scanner_menus.menu_for(scanner, Progress(key, state, 100, None, "task", result))
                self.assertTrue(menu.headline and menu.question.endswith("?") and menu.reveals, (key, state))
                self.assertIn(menu.name, menu.text())
            questions.add(menu.question)
        self.assertEqual(len(questions), len(keys) + 1)
        failed = scanner_menus.menu_for(Scanner("zero", "Zero Breach", "d", "shield"),
                                        Progress("zero", "error", 100, None, "t", Result("error", "The engine stopped.")))
        self.assertEqual((failed.headline, failed.summary), ("This scanner could not finish", "The engine stopped."))

    def test_network_menu_names_each_exposed_port(self):
        listeners = {("0.0.0.0", 8080, None), ("127.0.0.1", 631, None), ("::1", 631, None)}
        with patch.object(scans, "accessible_listeners", return_value=(listeners, False)):
            result = scans.scan_network(lambda *_: None, threading.Event(), None)
        self.assertEqual(result.report["local_only"], 2)
        menu = scanner_menus.menu_for(BUILTINS[5], Progress("network", result.state, 100, 100, "t", result))
        self.assertEqual(menu.question, "What can reach this device over the network?")
        self.assertEqual(menu.sections[1].rows[0].label, "TCP 8080 on 0.0.0.0")
        self.assertEqual(menu.sections[0].rows[1].value, "2")

    def test_posture_menu_lists_each_protection_with_its_state(self):
        outputs = iter([(0, "Status: active"), (1, "")])
        with patch.object(scans, "WINDOWS", False), patch.object(scans, "MAC", True), \
                patch.object(scans, "command", lambda *_args, **_options: next(outputs, (0, "assessments disabled"))):
            result = scans.scan_posture(lambda *_: None, threading.Event(), None)
        states = {control["name"]: control["state"] for control in result.report["controls"]}
        self.assertEqual(states, {"FileVault": "off", "Application Firewall": "unverified", "Gatekeeper": "off"})
        menu = scanner_menus.menu_for(BUILTINS[3], Progress("posture", result.state, 100, None, "t", result))
        self.assertEqual(menu.headline, "A built-in protection is turned off")
        self.assertIn("FileVault", menu.summary)

    def test_saved_review_keeps_report_menus_and_still_reads_older_reviews(self):
        scanner = BUILTINS[1]
        result = Result("clear", "No miners.", [], {"kind": "miner", "processes": 90, "unreadable": 0, "signatures": 17})
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            scans.store_review(root, (scanner,), {"miner": Progress("miner", "clear", 100, 100, "No miners.", result)})
            _, states, _ = scans.load_review(root)
            self.assertEqual(states["miner"].result.report["processes"], 90)
            saved = scans.read_json(root / "latest-review.json")
            del saved["progress"]["miner"]["result"]["report"]
            (root / "latest-review.json").write_text(json.dumps(saved), encoding="utf-8")
            _, states, _ = scans.load_review(root)
        self.assertEqual(states["miner"].result.report, {})
        menu = scanner_menus.menu_for(scanner, states["miner"])
        self.assertEqual(menu.headline, "No known cryptominer is running")


class ScannerDialogTests(unittest.TestCase):
    def test_card_report_menu_renders_and_hands_findings_to_the_review(self):
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        from PySide6.QtWidgets import QApplication, QWidget

        from mini_scanner.scanner_view import ScannerDialog

        app = QApplication.instance() or QApplication([])
        owner = QWidget()
        report = scans.zero_report(zero_document(), [1, 0, 0])
        result = Result("review", "1 spyware indicator(s) to review", [Finding("Finding · bad.example", "browser")], report)
        dialog = ScannerDialog(owner, BUILTINS[0], Progress("zero", "review", 100, 100, "t", result))
        self.assertEqual(dialog.headline.text(), "Possible spyware evidence found")
        self.assertEqual(dialog.review.text(), "Review findings (1)")
        self.assertTrue(dialog.review.isEnabled())
        dialog.review.click()
        self.assertTrue(dialog.review_requested)
        empty = ScannerDialog(owner, BUILTINS[1], Progress("miner"))
        self.assertFalse(empty.review.isEnabled())
        self.assertEqual(empty.headline.text(), "Not scanned yet")
        owner.deleteLater()
        app.processEvents()


if __name__ == "__main__":
    unittest.main()
