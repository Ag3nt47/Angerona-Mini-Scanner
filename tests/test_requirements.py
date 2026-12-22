"""Each scanner's requirements are checked before it runs, and Mini Scanner supplies what it can."""
from pathlib import Path
import tempfile
import threading
import types
import unittest
from unittest.mock import patch

from mini_scanner import advanced, requirements, scans
from mini_scanner.advanced import AdvancedTools, binary_name
from mini_scanner.requirements import blocker, describe, needs, supply
from mini_scanner.scans import Result, ScanBatch
from mini_scanner.storage import sha256_file, write_json
from mini_scanner.tools import Tools

IDENTITY = "a" * 24


def install(root, key, *, versions=("v1.0.0",)):
    """A managed scanner as a verified install leaves it."""
    tools = AdvancedTools(root)
    folder = tools.root / f"{key}-{IDENTITY}"
    folder.mkdir()
    binary = folder / binary_name(key)
    binary.write_bytes(b"verified scanner")
    record = {"id": IDENTITY, "asset_id": IDENTITY, "versions": list(versions), "tree": None,
              "binary_sha256": sha256_file(binary, 1024), "rules_sha256": None}
    if key == "yara":
        rules = folder / "compiled.yarc"
        rules.write_bytes(b"compiled rules")
        record["rules_sha256"] = sha256_file(rules, 1024)
    write_json(tools.root / f"{key}.json", record)
    return binary


class Requirements(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def test_zero_breach_names_the_session_it_refuses(self):
        with patch.object(scans, "elevated", return_value=True):
            found = needs("zero", self.root, tools=Tools(self.root))
        self.assertEqual([need.name for need in found],
                         ["Ordinary user session", "Verified Zero Breach engine", "3 GiB of free temporary space"])
        self.assertIn("Needs: Ordinary user session", blocker(found))
        with patch.object(scans, "elevated", return_value=False), \
                patch.object(requirements.shutil, "disk_usage", return_value=types.SimpleNamespace(free=1024)):
            self.assertIn("Needs: 3 GiB of free temporary space · 0.0 GiB free", blocker(needs("zero", self.root)))

    def test_a_verified_managed_scanner_needs_nothing_more(self):
        install(self.root, "gitleaks")
        found = needs("gitleaks", self.root)
        self.assertTrue(all(need.met for need in found))
        self.assertIsNone(blocker(found))
        self.assertIn("✓ Gitleaks program — Verified · v1.0.0", describe(found))

    def test_changed_or_missing_scanner_files_are_reinstalled_by_mini_scanner(self):
        binary = install(self.root, "yara")
        (binary.parent / "compiled.yarc").write_bytes(b"other rules")
        changed = needs("yara", self.root)
        self.assertEqual([(need.met, need.fix) for need in changed], [(False, "reinstall")])
        self.assertIn("Mini Scanner reinstalls it at the next update check", blocker(changed))
        binary.unlink()
        missing = needs("yara", self.root)
        self.assertEqual([(need.met, need.fix) for need in missing], [(False, "reinstall")])
        self.assertIn("missing from this computer", missing[0].detail)
        self.assertIn("(installed automatically)", describe(missing))
        # A scanner that was never installed is the person's choice, not a repair.
        self.assertEqual([(need.met, need.fix) for need in needs("osquery", self.root)], [(False, "")])

    def test_a_scanner_that_reads_a_chosen_file_says_so(self):
        install(self.root, "osv")
        found = needs("osv", self.root)
        self.assertEqual([need.name for need in found if not need.met], ["Dependency lockfile"])
        self.assertIn("Tools & updates → Scan inputs", blocker(found))
        lockfile = self.root / "package-lock.json"
        lockfile.write_text("{}", encoding="utf-8")
        write_json(self.root / "scan-inputs.json", {"osv": str(lockfile)})
        self.assertIsNone(blocker(needs("osv", self.root)))

    def test_supply_reinstalls_a_damaged_scanner_and_leaves_a_sound_one(self):
        binary = install(self.root, "gitleaks")
        calls = []
        with patch.object(AdvancedTools, "check", lambda self, key, emit, stop, **options: calls.append((key, options["repair"]))):
            self.assertEqual(supply("gitleaks", self.root, lambda _: None, threading.Event(), run=None), [])
            binary.write_bytes(b"tampered")
            self.assertEqual(supply("gitleaks", self.root, lambda _: None, threading.Event(), run=None),
                             ["Gitleaks program"])
        self.assertEqual(calls, [("gitleaks", True)])

    def test_repair_replaces_the_damaged_copy_with_the_verified_download(self):
        binary = install(self.root, "gitleaks", versions=("v8.0.0",))
        binary.write_bytes(b"tampered")
        asset = advanced.Asset("v8.0.0", "gitleaks.zip", "https://github.com/gitleaks/gitleaks/releases/download/v8.0.0/gitleaks.zip",
                               None, "b" * 64)
        identity = advanced.identity_for((asset,))
        (AdvancedTools(self.root).root / f"gitleaks-{IDENTITY}").rename(AdvancedTools(self.root).root / f"gitleaks-{identity}")
        record = AdvancedTools(self.root).root / "gitleaks.json"
        write_json(record, {"id": identity, "asset_id": identity, "versions": ["v8.0.0"], "tree": None,
                            "binary_sha256": "0" * 64, "rules_sha256": None})

        def fetched(_asset, path, report, _stop):
            path.write_bytes(b"archive")
            report(7, 7)

        def unpacked(_archive, _expected, destination, **_):
            destination.write_bytes(b"verified scanner")

        events = []
        with patch.object(advanced, "fetch", fetched), patch.object(advanced, "unpack_one", unpacked):
            AdvancedTools(self.root).check("gitleaks", events.append, threading.Event(), assets=(asset,),
                                           run=lambda argv, stop, **_: (0, "gitleaks 8.0.0"), repair=True)
        self.assertEqual(events[-1].state, "installed")
        self.assertTrue(all(need.met for need in needs("gitleaks", self.root)))
        installed = AdvancedTools(self.root).get("gitleaks")["binary"]
        self.assertEqual(installed.read_bytes(), b"verified scanner")
        # Without `repair`, an installed copy at this version is left alone, damaged or not.
        installed.write_bytes(b"tampered again")
        AdvancedTools(self.root).check("gitleaks", events.append, threading.Event(), assets=(asset,), run=None)
        self.assertEqual(events[-1].state, "current")


class ClamSignatures(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name) / "data"
        (self.root / "advanced").mkdir(parents=True)
        self.bin = Path(temp.name) / "clamav"
        self.bin.mkdir()
        suffix = ".exe" if scans.WINDOWS else ""
        self.clamscan = self.bin / f"clamscan{suffix}"
        self.clamscan.write_bytes(b"")
        self.freshclam = self.bin / f"freshclam{suffix}"
        located = patch.object(advanced, "locate_clam", return_value=self.clamscan)
        located.start()
        self.addCleanup(located.stop)

    def test_clamav_without_signatures_gets_them_from_its_own_updater(self):
        self.freshclam.write_bytes(b"")
        found = needs("clam", self.root)
        self.assertEqual([(need.name, need.met, need.fix) for need in found],
                         [("ClamAV", True, ""), ("ClamAV signature database", False, "signatures")])
        self.assertIsNone(blocker(found), "ClamAV may keep signatures where Mini Scanner does not look")
        ran = []

        def updater(argv, stop, *, work, timeout, budget):
            ran.append(argv)
            folder = Path(next(part for part in argv if part.startswith("--datadir=")).split("=", 1)[1])
            (folder / "daily.cvd").write_bytes(b"signed database")
            self.assertIn("DatabaseMirror database.clamav.net",
                          Path(next(part for part in argv if part.startswith("--config-file=")).split("=", 1)[1]).read_text())
            return 0, ""

        events = []
        self.assertEqual(supply("clam", self.root, events.append, threading.Event(), run=updater),
                         ["ClamAV signature database"])
        self.assertEqual(ran[0][0], str(self.freshclam))
        self.assertEqual((self.root / "advanced/clamav-db/daily.cvd").read_bytes(), b"signed database")
        self.assertEqual([event.state for event in events], ["installing", "installed"])
        self.assertTrue(all(need.met for need in needs("clam", self.root)))
        self.assertEqual(supply("clam", self.root, events.append, threading.Event(), run=updater), [])
        self.assertEqual(len(ran), 1)

    def test_a_failed_download_leaves_no_half_database(self):
        self.freshclam.write_bytes(b"")
        with self.assertRaises(ValueError):
            supply("clam", self.root, lambda _: None, threading.Event(), run=lambda argv, stop, **_: (1, "no network"))
        self.assertFalse((self.root / "advanced/clamav-db").exists())

    def test_an_installation_with_its_own_signatures_is_left_alone(self):
        (self.bin / "database").mkdir()
        (self.bin / "database/main.cld").write_bytes(b"signatures")
        self.assertTrue(all(need.met for need in needs("clam", self.root)))
        # No updater beside the scanner: nothing Mini Scanner can fetch.
        (self.bin / "database/main.cld").unlink()
        self.assertEqual([need.fix for need in needs("clam", self.root)], ["", ""])


class ScanPreflight(unittest.TestCase):
    def test_a_scanner_with_missing_files_stays_listed_and_says_what_it_needs(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            install(root, "gitleaks").unlink()
            ran = []
            stub = {key: (lambda update, stop, tools, key=key: ran.append(key) or Result("clear", "ok"))
                    for key in scans.RUNNERS}
            with patch.object(scans, "RUNNERS", stub), patch.object(scans, "elevated", return_value=False), \
                    patch.object(scans, "defender_exe", return_value=Path("MpCmdRun.exe")):
                batch = ScanBatch(Tools(root), threading.Event())
                self.assertIn("gitleaks", [scanner.key for scanner in batch.scanners])
                state = batch.run(lambda _: None)
            self.assertEqual(state["gitleaks"].state, "limited")
            self.assertIn("Needs: Gitleaks program", state["gitleaks"].task)
            self.assertIn("reinstalls it at the next update check", state["gitleaks"].task)
            self.assertEqual(sorted(ran), sorted(scanner.key for scanner in scans.BUILTINS if scanner.available))


class ZeroBreachTimeLimit(unittest.TestCase):
    def test_the_limit_leaves_room_for_the_time_the_engine_says_it_takes(self):
        engine = (Path(scans.__file__).resolve().parent / "assets/zero_breach/engine.py").read_text(encoding="utf-8")
        self.assertIn("This check usually takes 15 to 20 minutes.", engine)
        # A 15-minute limit stopped scans that were still fingerprinting files on a busy PC.
        self.assertGreaterEqual(scans.ZERO_TIMEOUT, 2 * 20 * 60)


class ScansSurviveBusyFiles(unittest.TestCase):
    def test_a_file_windows_will_not_describe_does_not_end_the_scan(self):
        # Zero Breach ended in "Required scanner input or command was unavailable" a few
        # minutes into a scan, while Defender was scanning the same folder.
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "kept.bin").write_bytes(b"x" * 100)
            (root / "being-deleted.bin").write_bytes(b"x" * 50)
            (root / "locked-folder").mkdir()
            real_scandir = scans.os.scandir

            class Refusing:
                def __init__(self, entry):
                    self.entry, self.path = entry, entry.path

                def is_dir(self, **options):
                    return self.entry.is_dir(**options)

                def is_file(self, **options):
                    return self.entry.is_file(**options)

                def stat(self, **options):
                    if self.entry.name == "being-deleted.bin":
                        raise PermissionError(13, "Access is denied")
                    return self.entry.stat(**options)

            class Listing:
                def __init__(self, path):
                    if Path(path).name == "locked-folder":
                        raise PermissionError(13, "Access is denied")
                    self.entries = real_scandir(path)

                def __enter__(self):
                    return (Refusing(entry) for entry in self.entries.__enter__())

                def __exit__(self, *details):
                    return self.entries.__exit__(*details)

            with patch.object(scans.os, "scandir", Listing):
                self.assertEqual(scans.workspace_size(root, 10_000), 100)

    def test_a_scanner_that_runs_out_of_time_says_so(self):
        def late(update, stop, tools):
            raise TimeoutError("The operation exceeded its time limit.")

        with tempfile.TemporaryDirectory() as temp:
            stub = dict.fromkeys(scans.RUNNERS, lambda update, stop, tools: Result("clear", "ok")) | {"miner": late}
            with patch.object(scans, "RUNNERS", stub), patch.object(scans, "elevated", return_value=False), \
                    patch.object(scans, "defender_exe", return_value=Path("MpCmdRun.exe")):
                state = ScanBatch(Tools(Path(temp)), threading.Event()).run(lambda _: None)
        self.assertEqual((state["miner"].state, state["miner"].task),
                         ("limited", "The scanner did not finish within its time limit."))

    def test_a_defender_scan_past_its_limit_points_to_windows_security(self):
        def never(argv, stop, **_):
            raise TimeoutError("The operation exceeded its time limit.")

        with patch.object(scans, "defender_exe", return_value=Path("MpCmdRun.exe")), patch.object(scans, "command", never):
            result = scans.scan_defender(lambda *_: None, threading.Event(), None)
        self.assertEqual(result.state, "limited")
        self.assertIn("did not finish in 30 minutes", result.message)


class WindowsChecks(unittest.TestCase):
    def test_drive_encryption_is_read_without_an_administrator(self):
        asked = []

        def answered(encryption):
            def run(argv, stop, **_):
                asked.append(argv[-1])
                return 0, encryption if "BitLockerProtection" in argv[-1] else "True,True,True"
            return run

        with patch.object(scans, "WINDOWS", True), patch.object(scans, "MAC", False):
            with patch.object(scans, "command", answered("1")):
                self.assertEqual(scans.scan_posture(lambda *_: None, threading.Event(), None).state, "clear")
            for off in ("0", "2", "5"):
                with patch.object(scans, "command", answered(off)):
                    result = scans.scan_posture(lambda *_: None, threading.Event(), None)
                self.assertEqual((result.state, [finding.title for finding in result.findings]),
                                 ("review", ["Drive encryption (BitLocker) needs review"]))
        self.assertFalse([query for query in asked if "Get-BitLockerVolume" in query],
                         "Get-BitLockerVolume answers only an administrator")

    def test_a_nameless_kernel_process_is_not_an_unreadable_one(self):
        def process(pid, parent, name):
            return types.SimpleNamespace(pid=pid, ppid=lambda: parent,
                                         info={"name": name, "exe": "", "create_time": 0, "username": None, "pid": pid})

        listed = [process(4, 0, "System"), process(140, 4, ""), process(9000, 800, ""), process(812, 800, "app.exe")]
        with patch.object(scans, "WINDOWS", True), patch.object(scans.psutil, "process_iter", return_value=listed):
            processes, unreadable = scans.process_data(threading.Event())
        self.assertEqual(([item["name"] for item in processes], unreadable), (["System", "app.exe"], 1))


class ToolsPage(unittest.TestCase):
    def setUp(self):
        import os

        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        from PySide6.QtWidgets import QApplication

        from mini_scanner import ui

        self.ui = ui
        self.app = QApplication.instance() or QApplication([])
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.binary = install(self.root, "gitleaks")
        for target in (patch.object(ui.MiniWindow, "_check_updates"),
                       patch.object(ui.AppUpdates, "automatic", return_value=None)):
            target.start()
            self.addCleanup(target.stop)
        self.window = ui.MiniWindow(self.root)
        self.addCleanup(self.window.deleteLater)

    def test_tool_details_list_requirements_and_the_update_check_repairs_a_tool(self):
        from PySide6.QtWidgets import QPlainTextEdit

        window = self.window
        window._set_tool_list()
        window._tool_details(window.tool_list.item(window.tool_keys.index("gitleaks")))
        shown = window.tool_dialog.findChild(QPlainTextEdit).toPlainText()
        self.assertIn("Requirements:", shown)
        self.assertIn("✓ Gitleaks program — Verified · v1.0.0", shown)
        window.tool_dialog.close()

        self.binary.write_bytes(b"tampered")
        repaired, events = [], []
        window.update_event.connect(events.append)
        with patch.object(self.ui.AdvancedTools, "check",
                          lambda self, key, emit, stop, **options: repaired.append((key, options["repair"]))):
            window._supply_requirements()
        self.assertEqual(repaired, [("gitleaks", True)])
        with patch.object(self.ui.AdvancedTools, "check", side_effect=ValueError("GitHub is unreachable")):
            window._supply_requirements()
        self.app.processEvents()
        self.assertEqual([(event.key, event.state) for event in events], [("gitleaks", "failed")])
        self.assertIn("Could not install what Gitleaks needs · GitHub is unreachable", events[0].message)


if __name__ == "__main__":
    unittest.main()
