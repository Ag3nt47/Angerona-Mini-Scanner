"""Exercise every built-in and optional scanner using local synthetic inputs."""
from contextlib import nullcontext
import json
from pathlib import Path
import sys
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from mini_scanner import advanced, archives, scanner_menus, scans, storage


def progress(*_):
    pass


class ScannerRoutes(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name).resolve()
        self.tools = scans.Tools(self.root)
        self.stop = threading.Event()
        self.sample = self.root / "sample.txt"
        self.sample.write_text("fixture", encoding="utf-8")
        target = patch.object(scans, "elevated", return_value=False)
        target.start()
        self.addCleanup(target.stop)

    def test_zero_breach_partial_report_and_inconsistent_counts(self):
        doc = {"schema_version": "1.6", "tool": {"name": "zero-breach-toolkit", "version": "3.0.2"},
               "scope": {"scanned": True}, "scan_state": "partial", "modules": {},
               "verdict": {"findings_total": 0, "references_total": 0, "withdrawn_total": 0, "hits_total": 0}}

        def run(argv, stop, **options):
            storage.write_json(options["work"] / "report.json", doc)
            return 3, ""

        with patch.object(scans, "command", run), patch.object(self.tools, "zero_engine", return_value=(self.sample, "3.0.2")), \
                patch.object(scans.shutil, "disk_usage", return_value=SimpleNamespace(free=scans.ZERO_FREE_SPACE)):
            self.assertEqual(scans.scan_zero(progress, self.stop, self.tools).state, "limited")
            doc["verdict"]["hits_total"] = 1
            with self.assertRaisesRegex(ValueError, "inconsistent"):
                scans.scan_zero(progress, self.stop, self.tools)

    def test_miner_matches_executable_and_rechecks_process_identity_before_response(self):
        item = {"name": "test", "exe": str(self.root / "XMRig.EXE"), "pid": 901234, "create_time": 111}
        with patch.object(scans, "process_data", return_value=([item], 0)):
            result = scans.scan_miners(progress, self.stop, self.tools)
        self.assertEqual(result.findings[0].process, item)
        process = Mock()
        process.is_running.return_value = True
        process.create_time.return_value = 222
        with patch.object(scans.psutil, "Process", return_value=process):
            with self.assertRaisesRegex(ValueError, "identity"):
                scans.stop_miner(item)
            process.kill.assert_not_called()
            process.terminate.assert_not_called()

    def test_defender_and_posture_reports(self):
        with patch.object(scans, "defender_exe", return_value=self.sample), \
                patch.object(scans, "command", side_effect=[(2, ""), (0, "[]"), (0, ""), (1, "")]):
            self.assertEqual(scans.scan_defender(progress, self.stop, self.tools).state, "review")
            self.assertEqual(scans.scan_defender(progress, self.stop, self.tools).state, "limited")
        with patch.object(scans, "WINDOWS", True), \
                patch.object(scans, "command", side_effect=[(0, "True,True,True"), (1, "")]):
            posture = scans.scan_posture(progress, self.stop, self.tools)
            self.assertEqual(posture.state, "limited")
            self.assertEqual([row["state"] for row in posture.report["controls"]], ["on", "unverified"])

    def test_truncated_windows_registry_is_not_marked_clear(self):
        registry = Mock()
        registry.OpenKey.side_effect = lambda *_: nullcontext("key")
        registry.QueryInfoKey.return_value = (0, 501, 0)
        registry.EnumValue.return_value = ("sample", "fixture", 0)
        with patch.object(scans, "WINDOWS", True), patch.dict(sys.modules, winreg=registry), \
                patch.dict(scans.os.environ, APPDATA=str(self.root), ProgramData=str(self.root)):
            result = scans.scan_startup(progress, self.stop, self.tools)
        self.assertEqual(result.state, "limited")
        self.assertEqual(registry.EnumValue.call_count, 4 * 500)
        menu = scanner_menus.startup_menu(result, result.report)
        self.assertIn("first 500", menu[-1][0].rows[-1].value)

    def test_network_skips_loopback_but_records_partial_visibility(self):
        with patch.object(scans, "accessible_listeners", return_value=({("127.0.0.1", 80, 2)}, True)):
            result = scans.scan_network(progress, self.stop, self.tools)
        self.assertEqual(result.state, "limited")
        self.assertEqual(result.report["local_only"], 1)

    def optional(self, key, status, output="", report=None):
        folder = self.root / "bundle"
        folder.mkdir(exist_ok=True)
        binary = folder / "fixture"
        binary.write_bytes(b"inert data")
        digest = storage.sha256_file(binary, 100)
        entry = {"binary": binary, "binary_sha256": digest, "rules": binary, "rules_sha256": digest,
                 "tree": archives.tree_digest(folder)}

        def run(argv, stop, *, work, **options):
            if report is not None:
                name = {"gitleaks": "findings.json", "lynis": "report.dat"}.get(key, "report.json")
                (work / name).write_text(report, encoding="utf-8")
            return status, output

        with patch.object(advanced.AdvancedTools, "get", return_value=entry), \
                patch.object(advanced, "locate_clam", return_value=binary), patch.object(scans, "command", run):
            return scans.scan_advanced(progress, self.stop, self.tools, key, inventory=lambda: ([self.sample], 0))

    def test_file_scanner_matches_and_unusable_reports(self):
        for key, status, output, report, expected in [
            ("clam", 1, f"{self.sample}: Fixture FOUND", None, "review"),
            ("clam", 1, "unrecognized", None, "limited"),
            ("yara", 0, json.dumps({"matches": [{"file": str(self.sample)}]}), None, "review"),
            ("yara", 0, '{"matches":[]}', None, "clear"),
            ("yara", 0, "{}", None, "limited"),
            ("yara", 0, '{"matches":[{"file":"unknown"}]}', None, "limited"),
            ("gitleaks", 1, "", json.dumps([{"File": str(Path("0000") / self.sample.name)}]), "review"),
            ("gitleaks", 1, "", "[]", "limited"),
            ("gitleaks", 1, "", '[{"File":"unknown"}]', "limited"),
        ]:
            with self.subTest(key=key, expected=expected):
                self.assertEqual(self.optional(key, status, output, report).state, expected)

    def test_project_scanner_routing_and_output(self):
        lock, log = self.root / "package-lock.json", self.root / "fixture.evtx"
        lock.write_text("{}", encoding="utf-8")
        log.touch()
        storage.write_json(self.root / "scan-inputs.json", {"osv": str(lock), "hayabusa": str(log)})
        self.assertEqual(self.optional("osv", 1, report='{"results":[]}').state, "limited")
        self.assertEqual(self.optional("osv", 0, report='{"results":[]}').state, "clear")
        self.assertEqual(self.optional("hayabusa", 0, report='{"RuleTitle":"Example"}').state, "review")
        self.assertEqual(self.optional("lynis", 0, report="warning[]=ABC|Example").state, "review")
        row = {"name": "Test", "version": "1", "processes_total": "2", "listening_total": "3"}
        self.assertEqual(self.optional("osquery", 0, json.dumps([row])).state, "clear")
