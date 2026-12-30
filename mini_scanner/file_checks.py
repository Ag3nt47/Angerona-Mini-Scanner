"""Bounded static checks of selected scripts and scheduled launch definitions.

No interpreter or scheduler is invoked. Reports contain fixed reasons and file
paths only. A response requires the identity of the bytes actually inspected.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import plistlib
import re
import stat
from xml.etree import ElementTree

from . import scans
from .response import user_file


MAX_FILE = 256 * 1024
MAX_TOTAL = 6 * 1024 * 1024
MAX_SCRIPTS = 192
MAX_LAUNCH = 576
MAX_FINDINGS = 64
MAX_ENTRIES = 1800

_BROWSER = {".htm", ".html", ".js", ".mjs", ".cjs", ".hta"}
# Source and web formats outside the original response scope are review-only.
_REVIEW_ONLY = {".jsx", ".ts", ".tsx", ".mts", ".cts", ".vue", ".svelte", ".astro", ".es6", ".xhtml", ".svg"}
_SCRIPTS = _BROWSER | {
    ".ps1", ".psm1", ".bat", ".cmd", ".vbs", ".wsf", ".sh", ".bash", ".zsh",
    ".command", ".py", ".pyw", ".pl", ".rb", ".php", ".lua",
}
_POOL = re.compile(r"\bstratum(?:\+(?:tcp|ssl|tls))?://")
_OPTIONS = ("--wallet", "--coin", "--algo", "--pool", "--rig-id", "--donate-level")
_MINING_OPTION = re.compile(r"(?<!\w)(?:" + "|".join(_OPTIONS) + r")\b")
_BROWSER_MINER = re.compile(r"\b(?:coinhive|cryptoloot|crypto-loot)\s*\.\s*(?:anonymous|user)\b")
_BOT = re.compile(r"\b(?:mirai|gafgyt|qakbot|qbot|emotet|glupteba|botnet|trickbot|moobot|zloader)\b")
_CONTROL = re.compile(r"\b(?:c2|cnc|command[_.-]?control)[_.-]?(?:server|host|url|address|endpoint)\b")
_AGENT = re.compile(r"\b(?:bot[_.-]?(?:id|token)|ddos|flood[_.-]?(?:tcp|udp|http))\b")
_TRANSIENT = re.compile(r"(?:/tmp/|/var/tmp/|/dev/shm/|/downloads/|/appdata/local/temp/|%temp%/)")


def _classify(text, browser, scheduled):
    """Independent signals are required. No single program name authorizes removal."""
    text = text.lower()
    # Cheap literal checks skip costly boundary scans. Only the full expressions
    # decide matches, including Unicode word boundaries and option separators.
    pool = "stratum" in text and bool(_POOL.search(text))
    library = browser and ("coinhive" in text or "crypto" in text) and bool(_BROWSER_MINER.search(text))
    if browser and (library or (pool and "webassembly" in text)):
        return ("Browser mining indicators", "A browser script references a mining library or pool runtime.",
                pool and library)
    option = "--" in text and any(name in text for name in _OPTIONS) and bool(_MINING_OPTION.search(text))
    if pool or option or scheduled:
        client = any(name in text for name in scans.MINER_NAMES) and any(
            token[0] in scans.MINER_NAMES for token in re.finditer(r"[a-z0-9_-]+", text))
        if client or (pool and option):
            return ("Mining indicators", "A launch or pool configuration contains mining indicators. "
                    "Confirm who authorized this file.", client and pool)
    if (("c2" in text or "cnc" in text or "command" in text)
            and _CONTROL.search(text) and _AGENT.search(text)):
        family = bool(_BOT.search(text))
        return ("Possible bot control configuration",
                "A control endpoint appears with a bot identifier or traffic-abuse indicator. "
                "Verify its origin and purpose.", family and not browser)
    if scheduled and _TRANSIENT.search(text.replace("\\", "/")):
        return ("Unusual launch location", "A startup or scheduled action references temporary or downloaded files.", False)
    return None


def _linked(info):
    return stat.S_ISLNK(info.st_mode) or bool(getattr(info, "st_file_attributes", 0) & 0x400)


def _read(path, report):
    """Reject links and changed objects, charging attempted reads to the budget."""
    if (not path.is_absolute() or str(path).startswith(("//", "\\\\"))
            or any(ord(c) < 32 for c in str(path)) or path.resolve(strict=True) != path):
        raise ValueError
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or _linked(info)
            or info.st_size > min(MAX_FILE, MAX_TOTAL - report["bytes"])):
        raise ValueError
    report["bytes"] += info.st_size
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(path, flags), "rb") as stream:
        opened = os.fstat(stream.fileno())
        if not os.path.samestat(info, opened) or not stat.S_ISREG(opened.st_mode):
            raise ValueError
        data = stream.read(info.st_size + 1)
        after = os.fstat(stream.fileno())
        if len(data) != info.st_size or after.st_mtime_ns != info.st_mtime_ns:
            raise ValueError
    return data, info


def _text(data):
    encoding = "utf-16" if data.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8-sig"
    text = data.decode(encoding)
    if "\0" in text:
        raise ValueError
    return text


def _launch_records(kind, data):
    """Keep unrelated commands separate so their indicators cannot corroborate one another."""
    if kind == "plist":
        try:
            record = plistlib.loads(data)
        except Exception as exc:
            raise ValueError from exc
        if not isinstance(record, dict):
            raise ValueError
        program = record.get("Program", "")
        args = record.get("ProgramArguments", [])
        if (not isinstance(program, str) or not isinstance(args, list) or not (program or args)
                or not all(isinstance(arg, str) for arg in args)
                or sum(map(len, args)) > MAX_FILE):
            raise ValueError
        return [" ".join([program, *args])], False
    text = _text(data)
    if kind == "task":
        if "<!DOCTYPE" in text or "<!ENTITY" in text:
            raise ValueError
        task = ElementTree.fromstring(text)
        actions = task.findall(".//{*}Actions/*")
        commands = []
        for action in actions:
            if action.tag.rsplit("}", 1)[-1] == "Exec":
                command = action.findtext("{*}Command")
                if command:
                    commands.append(command + " " + action.findtext("{*}Arguments", ""))
        return commands, not commands or len(commands) != len(actions)
    lines = (line.strip() for line in text.splitlines())
    if kind == "service":
        commands = [line for line in lines if line.startswith(("Exec", "TryExec"))]
        return commands, not commands
    content = [line for line in lines if line and not line.startswith(("#", ";", "//", "::", "REM "))]
    return (content if kind == "cron" else ["\n".join(content)]), False


def _inspect(path, kind, report, findings):
    try:
        data, info = _read(path, report)
        records, incomplete = _launch_records(kind, data)
    except (OSError, ValueError, RuntimeError, ElementTree.ParseError):
        report["gaps"] += 1
        return
    if incomplete:
        report["gaps"] += 1
        if not records:
            return
    report["checked"] += 1
    suffix = path.suffix.lower()
    review_only = report["kind"] == "scripts" and suffix in _REVIEW_ONLY
    browser = suffix in _BROWSER or review_only
    candidates = (_classify(record, browser, report["kind"] == "persistence") for record in records)
    reason = max(filter(None, candidates), key=lambda result: result[2], default=None)
    if reason is None:
        return
    report["matches"] += 1
    if len(findings) >= MAX_FINDINGS:
        report["gaps"] += 1
        return
    title, detail, strong = reason
    if review_only:
        strong = False
    identity = None
    if strong and not browser and report["actionable"] < 16:
        candidate = user_file(path)
        if candidate and candidate.path == path and (
                candidate.inode, candidate.device, candidate.size, candidate.modified, candidate.digest
        ) == (info.st_ino, info.st_dev, len(data), info.st_mtime_ns, hashlib.sha256(data).hexdigest()):
            identity = candidate
            report["actionable"] += 1
    findings.append(scans.Finding(title, detail, actionable=identity is not None,
                                  path=str(path), file=identity, tripwire=strong))


def _result(report, findings):
    gaps, checked = report["gaps"], report["checked"]
    message = f"{checked} files inspected · {report['matches']} to review"
    if gaps:
        message += f" · {gaps} coverage gaps"
    state = "review" if findings else "limited" if gaps else "clear"
    return scans.Result(state, message, findings, report)


def scan_scripts(update, stop, tools):
    """Inspect script files in the same bounded local inventory as the file scanners."""
    scans.verify_cancel(stop)
    update(0, None, "Locating scripts in Downloads and Desktop")
    inventory = getattr(tools, "files", None)
    files, gaps = inventory() if callable(inventory) else scans.file_scope(stop)
    report = dict(kind="scripts", checked=0, gaps=gaps, matches=0, bytes=0, actionable=0)
    findings = []
    home = Path.home().resolve()
    roots = (home / "Downloads", home / "Desktop")
    if not files and not gaps and not any(folder.is_dir() for folder in roots):
        report["gaps"] += 1
    scripts, extra = [], []
    for path in files:
        suffix = path.suffix.lower()
        if suffix in _SCRIPTS:
            scripts.append(path)
        elif suffix in _REVIEW_ONLY:
            extra.append(path)
    # Keep the original formats first when sharing the bounded budget.
    scripts.extend(extra)
    report["gaps"] += max(0, len(scripts) - MAX_SCRIPTS)
    for index, path in enumerate(scripts[:MAX_SCRIPTS], 1):
        scans.verify_cancel(stop)
        if any(path.is_relative_to(root) for root in roots):
            _inspect(path, "script", report, findings)
        else:
            report["gaps"] += 1
        if index % 16 == 0 or index == min(len(scripts), MAX_SCRIPTS):
            update(95 * index // min(len(scripts), MAX_SCRIPTS), None, "Checking local script contents")
    scans.verify_cancel(stop)
    return _result(report, findings)


def _sources():
    home = Path.home().resolve()
    if scans.WINDOWS:
        system = Path(os.environ.get("SystemRoot", r"C:\Windows"))
        return (("script", home / "AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup"),
                ("task", system / "System32/Tasks"))
    if scans.MAC:
        return tuple(("plist", root) for root in (
            home / "Library/LaunchAgents", Path("/Library/LaunchAgents"), Path("/Library/LaunchDaemons")))
    return (("service", home / ".config/systemd/user"), ("service", home / ".config/autostart"),
            ("service", Path("/etc/systemd/system")), ("cron", Path("/etc/crontab")),
            ("cron", Path("/etc/cron.d")), ("service", Path("/etc/xdg/autostart")))


def _entries(kind, root, stop, report):
    """Bounded traversal, including nested Windows Task Scheduler folders."""
    pending = [(root, 0)]
    while pending:
        scans.verify_cancel(stop)
        path, depth = pending.pop()
        try:
            if not path.is_absolute() or str(path).startswith(("//", "\\\\")):
                raise ValueError
            info = path.lstat()
            if _linked(info) or path.resolve(strict=True) != path:
                raise ValueError
            if kind == "cron" and stat.S_ISREG(info.st_mode):
                report["locations"] += 1
                yield path
                continue
            with os.scandir(path) as entries:
                report["locations"] += 1
                for entry in entries:
                    scans.verify_cancel(stop)
                    if report["entries"] >= MAX_ENTRIES:
                        report["gaps"] += 1
                        return
                    report["entries"] += 1
                    candidate = Path(entry.path)
                    if entry.is_dir(follow_symlinks=False):
                        if kind == "task" and depth < 4:
                            pending.append((candidate, depth + 1))
                        elif kind == "task":
                            report["gaps"] += 1
                        continue
                    suffix = candidate.suffix.lower()
                    if (kind in {"task", "cron"} or (kind == "plist" and suffix == ".plist")
                            or (kind == "script" and suffix in _SCRIPTS)
                            or (kind == "service" and suffix in {".service", ".desktop"})):
                        yield candidate
        except FileNotFoundError:
            if depth:
                report["gaps"] += 1
        except (OSError, ValueError, RuntimeError):
            report["gaps"] += 1


def scan_persistence(update, stop, tools):
    """Examine launch definitions as data without enabling or removing any of them."""
    scans.verify_cancel(stop)
    findings = []
    report = dict(kind="persistence", checked=0, gaps=0, matches=0, bytes=0, actionable=0,
                  entries=0, locations=0)
    sources = _sources()
    attempted = 0
    for index, (kind, root) in enumerate(sources):
        update(95 * index // len(sources), None, "Reading scheduled launch locations")
        for path in _entries(kind, root, stop, report):
            attempted += 1
            if attempted > MAX_LAUNCH or report["bytes"] >= MAX_TOTAL:
                report["gaps"] += 1
                return _result(report, findings)
            _inspect(path, kind, report, findings)
    scans.verify_cancel(stop)
    if not report["locations"]:
        report["gaps"] += 1
    return _result(report, findings)
