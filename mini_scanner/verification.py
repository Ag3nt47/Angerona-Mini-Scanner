"""Bounded, read-only checks of previously confirmed response targets.

Only the response worker writes the history, after a successful operation.
The history is a lookup hint, never evidence authorizing a second action.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import re
import stat
import threading
import time

import psutil

from . import scans
from .response import MAX_FILE, user_file, user_file_roots
from .storage import read_json, write_json

MAX_TARGETS = 32
MAX_PROCESSES = 4096
VERIFY_SECONDS = 4
_FILES = ("isolate", "delete")
_PROCESSES = ("kill", "block")
_DIGEST = re.compile("[a-f0-9]{64}")
_LOCK = threading.Lock()


def _path_key(raw):
    # Never retain account names, command lines, PIDs or full process paths.
    if not isinstance(raw, str) or not raw or not Path(raw).is_absolute():
        raise ValueError("Executable location is unavailable.")
    return hashlib.sha256(os.fsencode(os.path.normcase(raw))).hexdigest()


def _file_path(home, relative):
    if (not isinstance(relative, str) or not 0 < len(relative) <= 2048 or "\x00" in relative
            or Path(relative).anchor or ".." in Path(relative).parts or len(Path(relative).parts) > 64
            or (os.name == "nt" and ":" in relative)):
        raise ValueError("Invalid verification path.")
    path = home / relative
    if not any(path != root and path.is_relative_to(root) for root in user_file_roots(home)):
        raise ValueError("Verification path outside the supported user folders.")
    return path


def _check_entry(entry, home):
    if type(entry) is not dict or set(entry) != {"action", "target", "sha256"}:
        raise ValueError("Invalid verification record.")
    action, target, digest = entry["action"], entry["target"], entry["sha256"]
    if action in _FILES:
        _file_path(home, target)
    elif action not in _PROCESSES or not isinstance(target, str) or not _DIGEST.fullmatch(target):
        raise ValueError("Invalid verification target.")
    if digest is None and action == "kill":
        return
    if not isinstance(digest, str) or not _DIGEST.fullmatch(digest):
        raise ValueError("Invalid verification fingerprint.")


def _linked(info):
    return stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 1024


def _read(path, home):
    directory = path.parent.lstat()
    if (_linked(directory) or not stat.S_ISDIR(directory.st_mode)
            or hasattr(os, "getuid") and directory.st_uid != os.getuid()):
        raise ValueError("Private storage unavailable.")
    try:
        info = path.lstat()
    except FileNotFoundError:
        return [], 0
    if (_linked(info) or not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
            or hasattr(os, "getuid") and (info.st_uid != os.getuid() or info.st_mode & 0o077)):
        raise ValueError("Verification storage is not private.")
    try:
        document = read_json(path)
    except RecursionError as exc:
        raise ValueError("Invalid verification history.") from exc
    if (type(document) is not dict or type(document.get("schema")) is not int or document["schema"] != 1
            or type(document.get("targets")) is not list
            or not 1 <= len(document["targets"]) <= MAX_TARGETS
            or type(document.get("dropped")) is not int or not 0 <= document["dropped"] <= 1_000_000):
        raise ValueError("Invalid verification history.")
    for entry in document["targets"]:
        _check_entry(entry, home)
    return document["targets"], document["dropped"]


def record_action(root, action, finding, *, fingerprint=None):
    """Save one completed local action. A failure here cannot undo that action."""
    if finding.actionable is not True:
        raise ValueError("Review-only records cannot be confirmed responses.")
    home = Path.home().resolve()
    if action in _FILES and finding.file:
        target = str(finding.file.path.relative_to(home))
        fingerprint = finding.file.digest
    elif action in _PROCESSES and finding.process:
        executable = finding.process.get("exe")
        target = _path_key(executable)
        if fingerprint is None and finding.file and finding.file.path == Path(executable):
            fingerprint = finding.file.digest
    else:
        raise ValueError("Missing verification identity.")
    entry = {"action": action, "target": target, "sha256": fingerprint}
    _check_entry(entry, home)
    path = root / "verification.json"
    with _LOCK:
        entries, dropped = _read(path, home)
        entries = [entry] + [old for old in entries if old["target"] != target]
        dropped = min(1_000_000, dropped + max(0, len(entries) - MAX_TARGETS))
        write_json(path, {"schema": 1, "targets": entries[:MAX_TARGETS], "dropped": dropped})


def _running(wanted, stop, processes):
    """Filter one current snapshot to the operator's process paths."""
    found = {}
    try:
        username = psutil.Process().username()
        items, inaccessible = processes()
        partial = bool(inaccessible or not username or not items or len(items) > MAX_PROCESSES)
        for item in items[:MAX_PROCESSES]:
            scans.verify_cancel(stop)
            if item.get("username") and item["username"] != username:
                continue
            if not item.get("exe") or not username or not item.get("username"):
                partial = True
                continue
            key = _path_key(item["exe"])
            if key in wanted:
                found[key] = Path(item["exe"])
        return found, partial
    except (ValueError, OSError, psutil.Error):
        return found, True


def _file_status(path, digest, home, remaining):
    # Never follow a new link into a different folder, even to check absence.
    relative = path.relative_to(home)
    _file_path(home, str(relative))
    parent = home
    for part in relative.parts[:-1]:
        parent /= part
        info = parent.lstat()
        if _linked(info) or not stat.S_ISDIR(info.st_mode):
            raise ValueError("Parent changed.")
    try:
        info = path.lstat()
    except FileNotFoundError:
        return "absent", 0
    if _linked(info) or not stat.S_ISREG(info.st_mode) or info.st_size > remaining:
        return "gaps", 0
    # user_file rechecks the current identity, ownership and fingerprint.
    identity = user_file(path)
    if identity is None or identity.size != info.st_size:
        return "gaps", info.st_size
    return ("returned" if identity.digest == digest else "changed"), info.st_size


def verify_actions(root, stop, update, *, processes=None):
    scans.verify_cancel(stop)
    facts = dict(kind="verification", checked=0, matches=0, gaps=0, receipts=0, absent=0,
                 returned=0, changed=0, observed=0, dropped=0)
    try:
        home = Path.home().resolve()
        entries, facts["dropped"] = _read(root / "verification.json", home)
    except (OSError, ValueError, RuntimeError):
        facts["gaps"] = 1
        return scans.Result("limited", "Verification history could not be read safely.", report=facts)
    if not entries:
        return scans.Result("limited", "No completed actions to verify yet.", report=facts)
    facts["receipts"] = len(entries)
    update(0, None, "Checking recent response targets")
    deadline = time.monotonic() + VERIFY_SECONDS
    wanted = {row["target"] for row in entries if row["action"] in _PROCESSES}
    running, partial = {}, False
    if wanted:
        running, partial = _running(wanted, stop, processes or (lambda: scans.process_data(stop)))
    findings = []
    remaining = MAX_FILE
    for index, row in enumerate(entries, 1):
        scans.verify_cancel(stop)
        is_process = row["action"] in _PROCESSES
        path = running.get(row["target"]) if is_process else _file_path(home, row["target"])
        status = "gaps"
        if path is None:
            status = "gaps" if partial else "absent"
        elif row["sha256"] and time.monotonic() < deadline:
            try:
                status, used = _file_status(path, row["sha256"], home, remaining)
                remaining -= used
            except (OSError, ValueError, RuntimeError):
                status = "gaps"
        if is_process and path is not None and status in {"absent", "gaps"}:
            status = "observed"
        facts[status] += 1
        if status in {"returned", "changed", "observed"}:
            title = {"returned": "Original file fingerprint seen again",
                     "changed": "Different file at the original location",
                     "observed": "Executable path seen again"}[status]
            detail = ("A same-user process reports this executable location. " if is_process else "")
            detail += ("The original content could not be verified. " if status == "observed" else "")
            detail += "Run a fresh scan before deciding whether this needs attention."
            findings.append(scans.Finding(title, detail, path=str(path), actionable=False,
                                          tripwire=status == "returned"))
        scans.verify_cancel(stop)
        facts["checked"] += 1
        pct = index * 100 // len(entries)
        update(pct, pct, "Verifying recent response targets")
    facts["matches"] = len(findings)
    facts["gaps"] += facts["observed"]
    state = "review" if findings else "limited" if facts["gaps"] else "clear"
    message = (f"{len(entries)} recent targets · {facts['absent']} absent · "
               f"{len(findings)} to review · {facts['gaps']} unverified")
    return scans.Result(state, message, findings, facts)


def scan_verification(update, stop, tools):
    return verify_actions(tools.root.parent, stop, update, processes=getattr(tools, "processes", None))
