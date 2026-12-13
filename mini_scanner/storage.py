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


def write_json(path: Path, payload: dict):
    fd, name = tempfile.mkstemp(prefix=".write-", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(payload, stream, ensure_ascii=True, allow_nan=False)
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
