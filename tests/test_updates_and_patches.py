"""Regression coverage for exact approval and staged update boundaries."""
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch
import zipfile

from mini_scanner import app_updates, patches, project_scans, tools
from mini_scanner.advanced import AdvancedTools, Asset, curated_assets, release_asset
from mini_scanner.archives import tree_digest, unpack


class PatchTests(unittest.TestCase):
    def test_mac_provider_labels_are_exact_and_require_review(self):
        sample = """Finding available software
* Label: Safari18.0VenturaAuto-18.0
    Title: Safari, Version: 18.0, Size: 3200KiB, Recommended: YES,
* Label: macOS Ventura 13.7.8-22H730
    Title: macOS Ventura 13.7.8, Version: 13.7.8, Size: 500KiB, Action: restart,
"""
        first, second = patches.mac_patches(sample, "13.7.7")
        self.assertEqual(first.key, "Safari18.0VenturaAuto-18.0")
        self.assertEqual(second.current, "13.7.7")
        self.assertEqual(second.restart, "Required")
        calls = []
        with patch.object(patches, "provider", return_value="mac"), patch.object(patches, "elevated", return_value=True):
            report = patches.install_patch(second, threading.Event(),
                                           discover_current=lambda *a, **k: [second],
                                           run=lambda argv, *_a, **_k: (calls.append(argv) or 0, ""))
            self.assertIn("Installer reported success", report)
            self.assertEqual(calls, [[patches.MAC_UPDATE, "--install", second.key]])
            with self.assertRaisesRegex(ValueError, "changed"):
                patches.install_patch(second, threading.Event(), discover_current=lambda *a, **k: [first],
                                      run=lambda *_a, **_k: self.fail("Applied a stale approval"))


class ArchiveTests(unittest.TestCase):
    def test_archive_cannot_escape(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            archive = root / "input.zip"
            with zipfile.ZipFile(archive, "w") as out:
                out.writestr("../payload", "test")
            with self.assertRaisesRegex(ValueError, "Unsafe archive"):
                unpack(archive, root / "stage")
            self.assertFalse((root / "payload").exists())

    def test_staged_hash_detects_edited_contents(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            item = root / "engine"
            item.write_bytes(b"original")
            initial = tree_digest(root)
            item.write_bytes(b"modified")
            self.assertNotEqual(initial, tree_digest(root))

    def test_release_with_no_desktop_payload_is_reported(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(
            app_updates, "newest_release", return_value={"tag_name": "mini-scanner-v987.0.0", "assets": []}
        ), patch.object(app_updates.sys, "frozen", False, create=True):
            messages = []
            app_updates.AppUpdates(Path(folder)).check(messages.append, threading.Event())
            self.assertEqual(messages[-1].state, "found")
            self.assertIn("open release to install", messages[-1].message)


class CatalogTests(unittest.TestCase):
    def test_lynis_uses_the_verified_bundle_from_a_path_with_spaces(self):
        release = Asset("3.1.7", "lynis.tar.gz", "", 1, "f" * 64)

        def create_bundle(_key, _archive, _active, binary, _tag):
            binary.write_text("fixture")

        def fetch_fixture(_asset, archive, _progress, _stop):
            archive.write_bytes(b"a")

        def version_probe(argv, _stop, *, work, timeout):
            self.assertEqual(argv[1:], ["--version", "--usecwd"])
            self.assertEqual(Path(argv[0]).parent, work)
            return 0, release.tag

        def audit(argv, _stop, *, work, cwd, timeout, budget):
            self.assertIn("--usecwd", argv)
            self.assertEqual(Path(argv[0]).parent, cwd)
            self.assertEqual(argv[argv.index("--profile") + 1], "./default.prf")
            self.assertNotIn(" ", argv[-1])
            self.assertEqual((cwd / argv[-1]).resolve(), (work / "report.dat").resolve())
            (work / "report.dat").write_text("suggestion[]=TEST|Sample hardening finding\n")
            return 0, ""

        with tempfile.TemporaryDirectory(prefix="Mini Scanner ") as folder, patch(
                "mini_scanner.advanced.install_tree", create_bundle), patch("mini_scanner.advanced.fetch", fetch_fixture), patch(
                "mini_scanner.scans.command", audit):
            root = Path(folder)
            manager = AdvancedTools(root)
            manager.check("lynis", lambda _: None, threading.Event(), assets=(release,), run=version_probe)
            result = project_scans.scan("lynis", manager.get("lynis"), root, lambda *_: None, threading.Event())
            self.assertEqual(result.state, "review")

    def test_public_github_metadata_requires_digest_for_the_selected_asset(self):
        digest = "a" * 64
        fragment = f'''<li><a href="/vendor/tool/releases/download/v2.0.0/other">Other</a>
        <clipboard-copy value="sha256:{digest}"></clipboard-copy></li>
        <li><a href="/vendor/tool/releases/download/v2.0.0/package.zip">Package</a></li>'''
        with patch.object(tools, "github_document", return_value=fragment.encode()):
            self.assertEqual(release_asset("vendor/tool", lambda _: "other", release={"tag_name": "v2.0.0"}).digest, digest)
            with self.assertRaisesRegex(ValueError, "published SHA-256"):
                release_asset("vendor/tool", lambda _: "package.zip", release={"tag_name": "v2.0.0"})

    def test_hayabusa_uses_the_offline_archive(self):
        def release(_repo, filename):
            name = filename("v4.5.2")
            return Asset("v4.5.2", name, "", 1, "f" * 64)

        with patch("mini_scanner.advanced.release_asset", release), patch("mini_scanner.advanced.sys.platform", "darwin"), patch(
                "mini_scanner.advanced.platform.machine", return_value="x86_64"):
            self.assertEqual(curated_assets("hayabusa")[0].name, "hayabusa-4.5.2-mac-x64.zip")


if __name__ == "__main__":
    unittest.main()
