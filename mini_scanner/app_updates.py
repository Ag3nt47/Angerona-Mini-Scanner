"""Verify and stage desktop releases, then replace the exiting application."""
from __future__ import annotations

import json
import os
from pathlib import Path
import platform
import plistlib
import shutil
import subprocess
import sys
import tempfile
import threading
from urllib.error import HTTPError

import psutil

from . import VERSION
from .advanced import MAX_DOWNLOAD, fetch, release_asset
from .archives import tree_digest, unpack
from .scans import command, elevated
from .storage import read_json, sha256_file, write_json
from .tools import APP_REPO, SHA256, Update, github_document, public_release, version

PREFIX = "mini-scanner-"
PRODUCT = "Angerona Mini Scanner"
WINDOWS_EXE = "Angerona-Mini-Scanner-windows-x64.exe"
BUNDLE_ID = "com.angerona.miniscanner"


def installation(executable):
    """Identify only layouts shipped by this project."""
    if executable.is_symlink() or not executable.is_file():
        return None
    if sys.platform == "darwin":
        bundle = executable.parents[2]
        if executable.name != PRODUCT or executable.parent.name != "MacOS" or bundle.suffix != ".app":
            return None
        with (bundle / "Contents/Info.plist").open("rb") as stream:
            if plistlib.load(stream).get("CFBundleIdentifier") != BUNDLE_ID:
                return None
        return "mac", bundle
    if sys.platform == "win32" and executable.name.casefold() == WINDOWS_EXE.casefold():
        return "exe", executable
    expected = "AngeronaMiniScanner" + (".exe" if sys.platform == "win32" else "")
    folder = executable.parent
    allowed = {expected, "_internal", ".DS_Store", "desktop.ini", "Thumbs.db"}
    if (executable.name == expected and (folder / "_internal").is_dir()
            and {item.name for item in folder.iterdir()} <= allowed):
        return "portable", folder
    return None


def asset_for(kind):
    arch = platform.machine().lower()
    if kind == "mac" and arch in {"arm64", "aarch64", "amd64", "x86_64"}:
        return f"Angerona-Mini-Scanner-macos-{'arm64' if arch in {'arm64', 'aarch64'} else 'x64'}.zip"
    if kind == "exe":
        return WINDOWS_EXE
    if kind == "portable" and arch in {"amd64", "x86_64", "x64"}:
        return "Angerona-Mini-Scanner-windows-x64.zip" if sys.platform == "win32" else "Angerona-Mini-Scanner-linux-x64.tar.gz"
    raise ValueError("This installation has no matching GitHub update package.")


def payload_at(directory, kind):
    if kind == "mac":
        target = directory / f"{PRODUCT}.app"
        return target, target / "Contents/MacOS" / PRODUCT
    if kind == "exe":
        return directory / WINDOWS_EXE, directory / WINDOWS_EXE
    folder = directory / PRODUCT
    binary = folder / ("AngeronaMiniScanner.exe" if sys.platform == "win32" else "AngeronaMiniScanner")
    return folder, binary


def newest_release():
    try:
        releases = json.loads(github_document(f"https://api.github.com/repos/{APP_REPO}/releases?per_page=30", 2_097_152))
    except HTTPError as exc:
        if exc.code not in {403, 429}:
            raise
        exc.close()
        releases = [public_release(APP_REPO)]
    releases = [item for item in releases if not item.get("draft") and not item.get("prerelease")
                and item.get("tag_name", "").startswith(PREFIX) and version(item["tag_name"][len(PREFIX):])]
    return max(releases, key=lambda item: version(item["tag_name"][len(PREFIX):]), default=None)


class AppUpdates:
    def __init__(self, root):
        self.root = root / "app-updates"

    def read_ready(self):
        try:
            record = read_json(self.root / "pending.json", 8192)
            remote = version(record["version"])
            if (not remote or remote <= version(VERSION) or not SHA256.fullmatch(record["asset"])
                    or not SHA256.fullmatch(record["tree"]) or record["kind"] not in {"mac", "exe", "portable"}):
                return None
            return record
        except (OSError, ValueError, KeyError, TypeError):
            return None

    def check(self, emit, stop):
        emit(Update("app", "Mini Scanner", "checking", "Checking GitHub for desktop updates"))
        release = newest_release()
        if not release or version(release["tag_name"][len(PREFIX):]) <= version(VERSION):
            emit(Update("app", "Mini Scanner", "current", f"Up to date · {VERSION}"))
            return
        tag = release["tag_name"]
        build = tag[len(PREFIX):].removeprefix("v")
        link = f"https://github.com/{APP_REPO}/releases/tag/{tag}"
        emit(Update("app", "Mini Scanner", "found", f"New Update Found · {build}", link=link))
        local = installation(Path(sys.executable)) if getattr(sys, "frozen", False) else None
        if not local or elevated() or not os.access(local[1].parent, os.W_OK):
            emit(Update("app", "Mini Scanner", "found", f"Update {build} available · open release to install", link=link))
            return
        kind, _ = local
        asset = release_asset(APP_REPO, lambda _: asset_for(kind), release=release)
        self.root.mkdir(mode=0o700, exist_ok=True)
        previous = self.read_ready()
        if previous and previous["asset"] == asset.digest and previous["kind"] == kind:
            emit(Update("app", "Mini Scanner", "ready", f"Verified {build} · installs when Mini Scanner closes", 100, 100, link))
            return
        with tempfile.TemporaryDirectory(prefix=".stage-", dir=self.root) as temporary:
            work = Path(temporary)
            staging = work / "payload"
            staging.mkdir()
            archive = work / "release"
            last = -1

            def progress(count, size):
                nonlocal last
                percent = count * 100 // size if size else None
                if percent != last:
                    last = percent
                    emit(Update("app", "Mini Scanner", "downloading", f"Downloading {build}", percent, link=link))

            fetch(asset, archive, progress, stop)
            emit(Update("app", "Mini Scanner", "installing", "Verifying desktop package", 100, 30, link))
            if kind == "exe":
                archive.rename(staging / WINDOWS_EXE)
                (staging / WINDOWS_EXE).chmod(0o700)
            else:
                unpack(archive, staging, symlinks=kind != "portable" or sys.platform != "win32")
            target, binary = payload_at(staging, kind)
            if installation(binary) != (kind, target):
                raise ValueError("The desktop package has an unexpected layout.")
            if kind == "mac":
                status, _ = command(["/usr/bin/codesign", "--verify", "--deep", "--strict", str(target)], stop)
                if status:
                    raise ValueError("The macOS bundle failed signature verification.")
            receipt = work / "probe.json"
            status, _ = command([str(binary), "--update-probe", str(receipt)], stop, work=work, timeout=100)
            if status or read_json(receipt, 1024) != {"version": build}:
                raise ValueError("The desktop package failed its version probe.")
            digest = tree_digest(target)
            if stop.is_set():
                raise InterruptedError("Desktop update staging was cancelled.")
            namespace = self.root / asset.digest
            if namespace.exists():
                if tree_digest(payload_at(namespace, kind)[0]) != digest:
                    raise ValueError("An existing staged app has a different fingerprint.")
            else:
                staging.rename(namespace)
            write_json(self.root / "pending.json", {"asset": asset.digest, "tree": digest, "version": build, "kind": kind})
        emit(Update("app", "Mini Scanner", "ready", f"Verified {build} · installs when Mini Scanner closes", 100, 100, link))

    def installable(self):
        """Return the staged update and this installation when the update can replace it."""
        record = self.read_ready()
        if not record or not getattr(sys, "frozen", False) or elevated():
            return None
        executable = Path(sys.executable)
        local = installation(executable)
        if not local or local[0] != record["kind"] or not os.access(local[1].parent, os.W_OK):
            return None
        return record, executable, local

    def automatic(self):
        """Return a staged update that has not had its one automatic restart yet."""
        try:
            ready = self.installable()
        except (OSError, ValueError, KeyError, TypeError):
            return None
        if not ready:
            return None
        try:
            if read_json(self.root / "automatic.json", 1024).get("asset") == ready[0]["asset"]:
                return None
        except (OSError, ValueError, AttributeError):
            pass
        return ready[0]

    def mark_automatic(self, record):
        # One automatic restart per staged package: a package that fails to
        # install must not restart the app every time it opens.
        write_json(self.root / "automatic.json", {"asset": record["asset"]})

    def schedule(self, *, restart=False):
        ready = self.installable()
        if not ready:
            return False
        record, executable, local = ready
        staged, binary = payload_at(self.root / record["asset"], local[0])
        if tree_digest(staged) != record["tree"]:
            raise ValueError("The staged update failed its integrity check.")
        parent = psutil.Process()
        job = {"ready": record, "target": str(executable), "old": sha256_file(executable, MAX_DOWNLOAD),
               "pid": parent.pid, "started": parent.create_time(), "restart": restart}
        write_json(self.root / "handoff.json", job)
        env = dict(os.environ, PYINSTALLER_RESET_ENVIRONMENT="1")
        detach = ({"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP | subprocess.DETACHED_PROCESS}
                  if sys.platform == "win32" else {"start_new_session": True})
        subprocess.Popen([str(binary), "--apply-app-update"], env=env, cwd=self.root, stdin=subprocess.DEVNULL,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, **detach)
        return True


def apply_staged(root):
    from PySide6.QtCore import QLockFile

    updater = AppUpdates(root)
    stop = threading.Event()
    job = {}
    reopen = False
    try:
        job = read_json(updater.root / "handoff.json", 8192)
        record = job["ready"]
        if (elevated() or record["version"] != VERSION or not SHA256.fullmatch(record["asset"])
                or record != read_json(updater.root / "pending.json", 8192)):
            raise ValueError("Staged update no longer matches the approved GitHub package.")
        kind = record["kind"]
        source, source_binary = payload_at(updater.root / record["asset"], kind)
        if Path(sys.executable).resolve() != source_binary.resolve() or tree_digest(source) != record["tree"]:
            raise ValueError("Staged update failed its integrity check.")
        try:
            parent = psutil.Process(job["pid"])
            if parent.create_time() == job["started"]:
                parent.wait(timeout=150)
        except psutil.NoSuchProcess:
            pass
        lock = QLockFile(str(root / "desktop.lock"))
        lock.setStaleLockTime(0)
        if not lock.tryLock(3000):
            raise ValueError("Mini Scanner is still open. The verified update will retry on exit.")
        # The app that asked for a restart has closed. If the install fails
        # from here on, the installed version is reopened in its place.
        reopen = True
        try:
            executable = Path(job["target"])
            local = installation(executable)
            if not local or local[0] != kind or sha256_file(executable, MAX_DOWNLOAD) != job["old"]:
                raise ValueError("The installed application changed since staging.")
            target = local[1]
            work = Path(tempfile.mkdtemp(prefix=".angerona-update-", dir=target.parent))
            replacement, backup = work / target.name, work / ("old-" + target.name)
            try:
                if kind == "exe":
                    shutil.copy2(source, replacement)
                else:
                    shutil.copytree(source, replacement, symlinks=True)
                if tree_digest(replacement) != record["tree"]:
                    raise ValueError("The replacement changed during copying.")
                if kind == "mac" and command(["/usr/bin/codesign", "--verify", "--deep", "--strict", str(replacement)], stop)[0]:
                    raise ValueError("Copied macOS bundle failed signature verification.")
                target.rename(backup)
                try:
                    replacement.rename(target)
                except OSError:
                    backup.rename(target)
                    raise
            finally:
                if not backup.exists() or target.exists():
                    shutil.rmtree(work, ignore_errors=True)
            (updater.root / "pending.json").unlink(missing_ok=True)
            write_json(updater.root / "result.json", {"version": VERSION, "status": "installed"})
        finally:
            lock.unlock()
        if job["restart"]:
            reopen_app(executable)
        return 0
    except (OSError, KeyError, ValueError, TypeError, RuntimeError, psutil.Error) as exc:
        try:
            write_json(updater.root / "result.json", {"version": VERSION, "status": "failed", "message": str(exc)[:250]})
            if reopen and isinstance(job, dict) and job.get("restart") is True:
                reopen_app(Path(job["target"]))
        except (OSError, KeyError, ValueError, TypeError):
            pass
        return 1


def reopen_app(executable):
    """Start the installed app again after an update attempt."""
    local = installation(executable)
    if not local:
        return False
    args = ["/usr/bin/open", "-n", str(local[1])] if local[0] == "mac" else [str(executable)]
    subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return True
