"""Private app state, portable resource paths, and validated local IPC writes."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile

ASSETS = Path(__file__).resolve().parent / "assets"


def data_dir() -> Path:
    if sys.platform == "win32":
        base = Path(os.getenv("LOCALAPPDATA") or Path.home() / "AppData/Local")
    elif sys.platform == "darwin":
        base = Path.home() / "Library/Application Support"
    else:
        base = Path(os.getenv("XDG_DATA_HOME") or Path.home() / ".local/share")
    root = base / "Angerona Mini Scanner"
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    return root


def read_json(path: Path, limit: int = 1_048_576):
    with path.open("rb") as stream:
        raw = stream.read(limit + 1)
    if len(raw) > limit:
        raise ValueError("JSON exceeds its size limit.")
    return json.loads(raw)


def write_json(path: Path, payload: dict, *, default=None):
    fd, name = tempfile.mkstemp(prefix=".write-", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(json.dumps(payload, ensure_ascii=True, allow_nan=False, default=default))
        os.replace(name, path)
    finally:
        Path(name).unlink(missing_ok=True)


def sha256_file(path: Path, maximum: int) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        remaining = maximum
        while chunk := stream.read(min(256 * 1024, remaining + 1)):
            remaining -= len(chunk)
            if remaining < 0:
                raise ValueError("File exceeds its scan budget.")
            digest.update(chunk)
    return digest.hexdigest()


def scratch_dir(kind: str, root: Path | None = None):
    """Keep private scan work under an app-owned folder and clean it on exit."""
    scratch = (root if root is not None else data_dir()) / "scratch"
    scratch.mkdir(mode=0o700, exist_ok=True)
    if scratch.is_symlink():
        raise OSError("Mini Scanner's scratch folder could not be verified.")
    return tempfile.TemporaryDirectory(prefix=f"{kind}-", dir=scratch, ignore_cleanup_errors=True)


def cleanup_temporary(root: Path) -> tuple[int, int]:
    """Remove stale app scratch from interrupted runs and redact session history separately."""
    import re
    import shutil
    import time

    now = time.time()
    entries, failures = 0, 0
    update_dir = root / "app-updates"
    try:
        pending = read_json(update_dir / "pending.json", 8192)["asset"]
        inactive = r"[a-f0-9]{64}" if isinstance(pending, str) else r"(?!)"
    except FileNotFoundError:
        pending, inactive = None, r"[a-f0-9]{64}"
    except (OSError, ValueError, TypeError, KeyError):
        pending, inactive = None, r"(?!)"
    for directory, prefix, folders in (
        (update_dir, rf"\.stage-[a-zA-Z0-9_]{{8}}|{inactive}", True),
        (root / "scratch", r"(?:zero|zero-probe|yara|gitleaks|clam|osv|osquery|hayabusa|lynis)-[a-zA-Z0-9_]{8}", True),
        (root / "tools", r"\.download-[a-zA-Z0-9_]{8}", False),
        (root / "advanced", r"\.(?:yara|gitleaks|osv|osquery|hayabusa|lynis)-[a-zA-Z0-9_]{8}", True),
    ):
        if not directory.is_dir() or directory.is_symlink():
            continue
        try:
            with os.scandir(directory) as items:
                for item in items:
                    if not re.fullmatch(prefix, item.name) or item.is_symlink() or (directory == update_dir and item.name == pending):
                        continue
                    try:
                        info = item.stat(follow_symlinks=False)
                        if (now - info.st_mtime < 48 * 3600
                                or hasattr(os, "getuid") and info.st_uid != os.getuid()):
                            continue
                        if folders and item.is_dir(follow_symlinks=False):
                            shutil.rmtree(item.path)
                        elif not folders and item.is_file(follow_symlinks=False) and info.st_nlink == 1:
                            Path(item.path).unlink()
                        else:
                            continue
                        entries += 1
                    except OSError:
                        failures += 1
        except OSError:
            failures += 1
    return entries, failures
