"""Concurrent, local-only scan adapters and supervised scanner processes."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
import ctypes
import json
from itertools import islice
from ipaddress import ip_address
import os
from pathlib import Path
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time

import psutil

from .response import FileIdentity, user_file
from .storage import read_json, scratch_dir, sha256_file
from .tools import Tools, checked_pack

WINDOWS = sys.platform == "win32"
MAC = sys.platform == "darwin"
HOME = Path.home()
POWERSHELL = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32/WindowsPowerShell/v1.0/powershell.exe"
MAX_REPORT = 8 * 1024 * 1024
# The engine says its standard check "usually takes 15 to 20 minutes", and on Windows a scan
# stopped at the limit leaves no report at all. Fifteen minutes ended real scans mid-check.
ZERO_TIMEOUT = 45 * 60
# Zero Breach reads a locked browser database from a private snapshot of up to
# 1 GiB (its own limit), and a single-file package also unpacks itself into the
# workspace. The workspace limit has to hold both, within the 3 GiB of free
# space required before the scan starts.
ZERO_FREE_SPACE = 3 * 1024 ** 3
ZERO_WORKSPACE_BUDGET = 2 * 1024 ** 3
START = Path(__file__).resolve().parent.parent / "launcher.py"
MINER_NAMES = {"xmrig", "xmrig-proxy", "minerd", "xmr-stak", "cpuminer", "cpuminer-opt",
               "ccminer", "nbminer", "lolminer", "teamredminer", "t-rex", "gminer",
               "ethminer", "bfgminer", "cgminer", "nanominer", "wildrig"}


@dataclass(frozen=True)
class Scanner:
    key: str
    name: str
    detail: str
    icon: str
    available: bool = True


BUILTINS = (
    Scanner("zero", "Zero Breach", "Spyware indicators", "shield"),
    Scanner("miner", "Crypto Miner Guard", "Mining process indicators", "cpu"),
    Scanner("defender", "Microsoft Defender", "Windows quick scan", "windows", WINDOWS),
    Scanner("posture", "System Posture", "Host security controls", "lock"),
    Scanner("startup", "Startup Audit", "Persistence locations", "layers"),
    Scanner("network", "Network Exposure", "Local listening interfaces", "network"),
    Scanner("botnet", "Botnet Guard", "Public TCP activity and indicators", "radar"),
    Scanner("behavior", "Mining Behavior Guard", "Processor use and mining signals", "cpu"),
    Scanner("scripts", "Script Guard", "Local scripts and web files", "shield"),
    Scanner("persistence", "Persistence Audit", "Scheduled launches and services", "layers"),
    Scanner("bandwidth", "Bandwidth Guard", "Transfer rates and relay programs", "network"),
    Scanner("verification", "Remediation Verification", "Recheck recent responses", "lock"),
)
BUNDLED = frozenset(s.key for s in BUILTINS if s.key not in {"zero", "defender"})
TRIPWIRE_KEYS = frozenset({"miner", "behavior", "botnet", "bandwidth", "scripts", "persistence", "verification"})


@dataclass(frozen=True)
class Finding:
    title: str
    detail: str
    process: dict | None = None
    actionable: bool = True
    path: str | None = None
    pid: int | None = None
    file: FileIdentity | None = None
    patch: dict | None = None
    tripwire: bool = False


@dataclass
class Result:
    state: str
    message: str
    findings: list[Finding] = field(default_factory=list)
    # Bounded facts for the scanner's own report menu (see scanner_menus).
    report: dict = field(default_factory=dict)


@dataclass
class Progress:
    key: str
    state: str = "waiting"
    overall: int = 0
    current: int | None = None
    task: str = "Ready to scan"
    result: Result | None = None


class Cancelled(Exception):
    pass


def app_command(*args):
    if getattr(sys, "frozen", False):
        return [sys.executable, *args]
    return [sys.executable, str(START), *args]


def elevated():
    if WINDOWS:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    return os.geteuid() == 0


def verify_cancel(stop):
    if stop.is_set():
        raise Cancelled()


def retire_child(child):
    try:
        process = psutil.Process(child.pid)
        children = process.children(recursive=True)
    except psutil.Error:
        children = []
    for process in children[::-1]:
        try:
            process.kill()
        except psutil.Error:
            pass
    if child.poll() is None:
        try:
            child.kill()
        except ProcessLookupError:
            pass
    child.wait(timeout=5)


def workspace_size(root, budget):
    """Bytes under `root`, counted until they pass `budget`. A scanner creates and deletes
    files here while this runs, and Windows refuses to describe a file that is being deleted or
    that antivirus holds open. Such a file is left out; it must not end the scan."""
    total = 0
    pending = [root]
    while pending:
        try:
            with os.scandir(pending.pop()) as entries:
                for entry in entries:
                    try:
                        if entry.is_dir(follow_symlinks=False):
                            pending.append(entry.path)
                        elif entry.is_file(follow_symlinks=False):
                            total += entry.stat(follow_symlinks=False).st_size
                            if total > budget:
                                return total
                    except OSError:
                        continue
        except OSError:
            continue
    return total


def command(argv, stop, *, timeout=20, work=None, cwd=None, budget=None, on_output=None, finish_on_timeout=False):
    verify_cancel(stop)
    deadline = time.monotonic() + timeout
    interrupt_sent = False
    engine_log = work / "engine-output.log" if work and "--zero-engine" in argv else None
    if engine_log:
        argv = [*argv, "--mini-output", str(engine_log)]
    with (engine_log.open("w+b") if engine_log else tempfile.TemporaryFile(dir=work)) as output:
        offset = 0
        fragment = b""
        env = None
        if work is not None or getattr(sys, "frozen", False):
            env = dict(os.environ)
        if work is not None:
            env.update(TMPDIR=str(work), TEMP=str(work), TMP=str(work),
                       PYTHONNOUSERSITE="1", PYINSTALLER_RESET_ENVIRONMENT="1")
        if env is not None and sys.platform.startswith("linux") and getattr(sys, "frozen", False):
            original = env.pop("LD_LIBRARY_PATH_ORIG", None)
            if original is None:
                env.pop("LD_LIBRARY_PATH", None)
            else:
                env["LD_LIBRARY_PATH"] = original
        with subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.STDOUT,
                              cwd=cwd or work, env=env, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)) as child:
            try:
                # Windows can wait on the process handle. On POSIX a timed
                # Popen.wait can busy-poll, so probe once early then use the
                # regular interruptible interval for long-running scans.
                first = True
                while child.poll() is None:
                    if WINDOWS:
                        try:
                            child.wait(timeout=0.25)
                        except subprocess.TimeoutExpired:
                            pass
                    else:
                        stop.wait(0.03 if first else 0.25)
                        first = False
                    verify_cancel(stop)
                    if child.poll() is not None:
                        break
                    if time.monotonic() >= deadline:
                        if not finish_on_timeout or interrupt_sent or WINDOWS:
                            raise TimeoutError("The operation exceeded its time limit.")
                        # Zero Breach handles SIGINT by finalizing its partial report.
                        child.send_signal(signal.SIGINT)
                        interrupt_sent = True
                        deadline = time.monotonic() + 25
                    if os.fstat(output.fileno()).st_size > 2 * 1024 * 1024:
                        raise ValueError("Scanner output exceeded its size limit.")
                    if on_output and engine_log:
                        try:
                            with engine_log.open("rb") as live:
                                live.seek(offset)
                                fresh = live.read(65_536)
                                offset = live.tell()
                        except OSError:  # held for a moment by antivirus; the next pass reads it
                            fresh = b""
                        *lines, fragment = (fragment + fresh).split(b"\n")
                        for line in islice(lines, 500):
                            on_output(line.decode("utf-8", errors="replace"))
                        if len(fragment) > 4096:
                            fragment = b""
                    if budget and workspace_size(work, budget) > budget:
                        raise ValueError("The scanner exceeded its temporary storage budget.")
            finally:
                if child.poll() is None:
                    retire_child(child)
            if budget and workspace_size(work, budget) > budget:
                raise ValueError("The scanner exceeded its temporary storage budget.")
            if interrupt_sent and child.returncode == -signal.SIGINT:
                raise TimeoutError("The operation exceeded its time limit.")
            output.seek(0)
            raw = output.read(2 * 1024 * 1024 + 1)
            if len(raw) > 2 * 1024 * 1024:
                raise ValueError("Scanner output exceeded its size limit.")
            return child.returncode, raw.decode("utf-8", errors="replace")


def zero_version(value, expected):
    return value in {expected, expected + " (single-file build)", expected + " (program build)"}


def describe_zero(path, expected, stop, *, root=None):
    if elevated():
        raise ValueError("Run Mini Scanner as an ordinary user to update Zero Breach.")
    with scratch_dir("zero-probe", root) as tmp:
        code, output = command(app_command("--zero-engine", str(path), "--describe", "--no-pause"),
                               stop, work=Path(tmp), timeout=35)
    description = json.loads(output)
    if (code != 0 or description.get("schema_version") != "1.6"
            or not zero_version(description.get("tool", {}).get("version"), expected)
            or description.get("tool", {}).get("name") != "zero-breach-toolkit"):
        raise ValueError("This Zero Breach release uses an unsupported scanner contract.")


def report_text(value, limit=300):
    """One bounded line of plain text for a report menu."""
    if not isinstance(value, (str, int, float)) or isinstance(value, bool):
        return ""
    text = " ".join("".join(char if char.isprintable() else " " for char in str(value)).split())
    return text if len(text) <= limit else text[:limit - 1] + "…"


def report_rows(value, limit):
    return [item for item in value if isinstance(item, dict)][:limit] if isinstance(value, list) else []


def report_count(value):
    return value if type(value) is int and 0 <= value < 10 ** 9 else None


def zero_report(doc, counts):
    """Keep the parts of a Zero Breach report that answer "have I been spied on?".

    Text copied from the scanned device or from indicator feeds stays plain,
    bounded text. A report the menu cannot read never fails the scan itself.
    """
    try:
        verdict = doc.get("verdict") if isinstance(doc.get("verdict"), dict) else {}
        indicators = doc.get("ioc_set") if isinstance(doc.get("ioc_set"), dict) else {}
        families = indicators.get("families") if isinstance(indicators.get("families"), dict) else {}
        modules = []
        for key, module in list(doc.get("modules", {}).items())[:24]:
            if not isinstance(module, dict):
                continue
            checks = report_rows(module.get("checks"), 400)
            notes = module.get("notes") if isinstance(module.get("notes"), list) else []
            modules.append({
                "key": report_text(key, 40), "status": report_text(module.get("status"), 24).upper(),
                "ran": sum(check.get("ran") is True for check in checks),
                "not_run": sum(check.get("ran") is False for check in checks),
                "hits": len(module.get("hits") or []) if isinstance(module.get("hits"), list) else 0,
                "note": next((report_text(check.get("reason"), 260) for check in checks
                              if check.get("ran") is False and check.get("reason")), ""),
                "notes": [report_text(note, 260) for note in notes[:2] if report_text(note, 260)],
            })
        steps = []
        for step in report_rows(doc.get("next_steps"), 6):
            links = [link for link in step.get("links") or [] if isinstance(link, str) and len(link) <= 200]
            steps.append({"id": report_text(step.get("id"), 40), "text": report_text(step.get("text"), 420),
                          "links": links[:4]})
        return {
            "kind": "zero",
            "verdict": report_text(verdict.get("status"), 60),
            "doctrine": report_text(doc.get("doctrine_line"), 320),
            "matches": counts[0], "references": counts[1], "withdrawn": counts[2],
            "timeline": len(doc.get("timeline") or []) if isinstance(doc.get("timeline"), list) else 0,
            "correlations": len(doc.get("correlations") or []) if isinstance(doc.get("correlations"), list) else 0,
            "indicators": report_count(indicators.get("count")),
            "indicator_age_days": report_count(indicators.get("age_days")),
            "indicators_stale": indicators.get("stale") is True,
            "families": {report_text(name, 80): report_count(total) or 0
                         for name, total in list(families.items())[:120] if report_text(name, 80)},
            "modules": modules,
            "doors": [{"state": report_text(door.get("state"), 16).lower(), "title": report_text(door.get("title"), 220),
                       "why": report_text(door.get("why"), 300), "fix": report_text(door.get("fix"), 420),
                       "severity": report_text(door.get("severity"), 16).lower()}
                      for door in report_rows(doc.get("doors"), 40)],
            "leads": [{"what": report_text(lead.get("what"), 260), "location": report_text(lead.get("location"), 260),
                       "usual_reason": report_text(lead.get("usual_reason"), 360)}
                      for lead in report_rows(doc.get("worth_a_look"), 30)],
            "gaps": [report_text(gap, 320) for gap in (verdict.get("gaps") or [])[:30]
                     if report_text(gap, 320)] if isinstance(verdict.get("gaps"), list) else [],
            "must_relay": [report_text(item.get("text"), 420) for item in report_rows(doc.get("must_relay"), 8)
                           if report_text(item.get("text"), 420)],
            "next_steps": [step for step in steps if step["text"]],
            "scan_type": report_text(doc.get("scope", {}).get("scan_type"), 24),
            "partial": doc.get("scan_state") == "partial",
        }
    except (AttributeError, TypeError, ValueError, KeyError):
        return {"kind": "zero", "matches": counts[0], "references": counts[1], "withdrawn": counts[2]}


def scan_zero(update, stop, tools):
    if elevated():
        return Result("limited", "Zero Breach requires an ordinary-user session.")
    update(0, None, "Verifying engine")
    engine, version = tools.zero_engine()
    with scratch_dir("zero", tools.root.parent) as temp:
        work = Path(temp)
        if shutil.disk_usage(work).free < ZERO_FREE_SPACE:
            return Result("limited", "Zero Breach requires 3 GiB of free temporary space.")
        report = work / "report.json"
        update(25, None, "Checking local spyware indicators")
        collectors = {
            "browser": "Inspecting browser records and caches",
            "hash": "Matching file fingerprints",
            "host": "Checking host indicators",
            "exploited-software": "Reviewing software versions",
            "wifi-settings": "Inspecting Wi-Fi settings",
            "trust-settings": "Inspecting certificate trust settings",
            "doors": "Checking exposed security settings",
            "unix-host": "Inspecting Unix startup and host records",
            "windows": "Inspecting Windows host records",
            "patterns": "Matching local file patterns",
        }

        def on_output(line):
            prefix = "[*] running check: "
            if line.startswith(prefix) and (task := collectors.get(line[len(prefix):].strip())):
                update(25, None, task)
            elif line.startswith("[browser]") and (count := re.search(r"\(([0-9,]+) records checked so far\)$", line)):
                update(25, None, f"Inspecting browser records · {count[1]} checked")

        try:
            code, _ = command(app_command("--zero-engine", str(engine), "--no-menu", "--no-pause",
                                         "--no-banner", "--no-version-check", "--scan-type", "default",
                                         "--indicator-cache", str(work / "cache"), "--no-feeds",
                                         "--json", str(report)),
                              stop, work=work, timeout=ZERO_TIMEOUT, budget=ZERO_WORKSPACE_BUDGET,
                              on_output=on_output, finish_on_timeout=True)
        except TimeoutError:
            return Result("limited", "Zero Breach reached its time limit before it could finish its report.")
        if not report.is_file():
            return Result("error", "Zero Breach exited without a review report.")
        update(75, 0, "Validating report")
        doc = read_json(report, MAX_REPORT)
    tool, scope, verdict = (doc[key] for key in ("tool", "scope", "verdict"))
    if (code not in {0, 2, 3} or doc.get("schema_version") != "1.6"
            or tool.get("name") != "zero-breach-toolkit" or not zero_version(tool.get("version"), version)
            or scope.get("scanned") is not True or doc.get("scan_state") not in {"completed", "partial"}):
        raise ValueError("Zero Breach did not return a supported completed scan report.")
    findings = []
    counts = [0, 0, 0]
    for key, module in doc["modules"].items():
        for item in module.get("hits", []):
            reference = item.get("evidence") == "referenced"
            withdrawn = item.get("withdrawn_only") is True
            kind = 1 if reference else 2 if withdrawn else 0
            counts[kind] += 1
            evidence = item.get("indicator") or item.get("detail") or "Local indicator"
            label = ("Finding", "Reference", "Withdrawn indicator")[kind]
            if len(findings) < 200:
                location = item.get("location") or item.get("artifact")
                path = location[:1024] if isinstance(location, str) and location else None
                reason = item.get("detail") or item.get("check") or item.get("evidence") or "Local indicator match"
                file = user_file(path) if path and kind == 0 and key in {"hash", "patterns"} and len(findings) < 32 else None
                findings.append(Finding(f"{label} · {str(evidence)[:150]}",
                                        f"{key} · {str(reason)[:380]}",
                                        actionable=kind == 0, path=path, file=file))
    if (counts != [verdict.get("findings_total"), verdict.get("references_total"), verdict.get("withdrawn_total")]
            or verdict.get("hits_total") != sum(counts) or (code == 0 and counts[0]) or (code == 2 and not counts[0])):
        raise ValueError("Zero Breach returned inconsistent finding counters.")
    gaps = (doc["scan_state"] == "partial" or code == 3 or scope.get("cancelled") is True
            or verdict.get("gaps") or doc.get("coverage", {}).get("not_checked"))
    report = zero_report(doc, counts)
    if counts[0]:
        summary = f"{counts[0]} spyware indicator(s) to review"
        return Result("review", summary + (" · coverage gaps" if gaps else ""), findings, report)
    if gaps:
        return Result("limited", "Zero Breach reported coverage gaps.", findings, report)
    return Result("clear", "Completed within the recorded Zero Breach coverage.", findings, report)


def miner_name(name):
    return Path(name).name.lower().removesuffix(".exe")


def kernel_process(process):
    """Windows lists a few kernel processes with no image name, each a child of System."""
    if not WINDOWS:
        return False
    try:
        return process.pid in {0, 4} or process.ppid() in {0, 4}
    except psutil.Error:
        return False


def process_data(stop):
    processes = []
    unavailable = 0
    for process in psutil.process_iter(["name", "exe", "create_time", "username", "pid"]):
        verify_cancel(stop)
        item = process.info
        if item.get("name"):
            processes.append(item)
        elif not kernel_process(process):
            unavailable += 1
    return processes, unavailable


def scan_miners(update, stop, tools):
    update(0, None, "Reading process inventory")
    processes, unavailable = tools.processes() if isinstance(tools, _ScanInventory) else process_data(stop)
    identities = {}
    automatic = getattr(tools, "tripwire", False)
    findings = []
    for index, item in enumerate(processes, 1):
        verify_cancel(stop)
        path = item["exe"]
        known = miner_name(path or "") in MINER_NAMES
        if known or miner_name(item["name"]) in MINER_NAMES:
            # A process label alone must never authorize an action on its host
            # interpreter. Reuse each identity across instances in this scan.
            if known and path not in identities and len(identities) < (3 if automatic else 32):
                identities[path] = user_file(path, limit=16 * 1024 * 1024) if automatic else user_file(path)
            findings.append(Finding(f"Mining-related process · {item['name'][:100]}",
                                    "A known miner name matched. Check whether mining is authorized.",
                                    item, path=path, pid=item["pid"], actionable=known, tripwire=known,
                                    file=identities.get(path)))
        if index % 20 == 0 or index == len(processes):
            current = index * 100 // max(1, len(processes))
            update(30 + current * 69 // 100, current, "Matching known miner signatures")
    report = {"kind": "miner", "processes": len(processes), "unreadable": unavailable,
              "signatures": len(MINER_NAMES), "matches": len(findings)}
    if findings:
        return Result("review", f"{len(findings)} mining-related process(es) to review", findings[:200], report)
    if unavailable or not processes:
        return Result("limited", f"{len(processes)} processes inspected · {unavailable} unreadable.", report=report)
    return Result("clear", f"No known miner names among {len(processes)} accessible processes.", report=report)


def stop_miner(item, *, expected_hash=None, force=False):
    if elevated() or item.get("pid") in {0, 1, os.getpid(), os.getppid()}:
        raise ValueError("This process cannot be stopped from Mini Scanner.")
    process = psutil.Process(item["pid"])
    if (not process.is_running() or process.create_time() != item.get("create_time")
            or process.username() != psutil.Process().username() or process.exe() != item.get("exe")
            or process.name() != item.get("name")):
        raise ValueError("The current process identity or owner did not match the scan.")
    if expected_hash is None and miner_name(process.exe() or "") not in MINER_NAMES:
        raise ValueError("This process no longer matches a miner name.")
    if expected_hash and sha256_file(Path(process.exe()), 96 * 1024 * 1024) != expected_hash:
        raise ValueError("Executable fingerprint changed.")
    process.kill() if force else process.terminate()
    try:
        process.wait(timeout=3)
    except psutil.TimeoutExpired as exc:
        raise ValueError("Termination requested. The process is still running.") from exc


def defender_exe():
    drive = Path(POWERSHELL.anchor)
    root = drive / "ProgramData/Microsoft/Windows Defender/Platform"
    candidates = sorted(root.glob("*/MpCmdRun.exe"), reverse=True)
    candidates.append(drive / "Program Files/Windows Defender/MpCmdRun.exe")
    for candidate in candidates:
        if candidate.is_file() and candidate.resolve() == candidate:
            return candidate
    return None


def scan_defender(update, stop, tools):
    exe = defender_exe()
    if exe is None:
        return Result("limited", "Microsoft Defender’s command-line scanner is unavailable.")
    update(0, None, "Running Windows quick scan")
    try:
        code, _ = command([str(exe), "-Scan", "-ScanType", "1"], stop, timeout=1800)
    except TimeoutError:
        return Result("limited", "Defender's quick scan did not finish in 30 minutes. Windows Security shows "
                      "its result when it ends.", report={"kind": "defender", "scan_exit": None, "detections": None})
    if code not in {0, 2}:
        return Result("limited", f"Defender returned exit code {code}. Review Windows Security.",
                      report={"kind": "defender", "scan_exit": code, "detections": None})
    update(75, None, "Checking Windows Security detections")
    query = ("$ErrorActionPreference='Stop'; [Console]::OutputEncoding=[Text.Encoding]::UTF8; "
             "$items=@(Get-MpThreatDetection | Where-Object { $_.InitialDetectionTime -gt "
             "(Get-Date).AddHours(-1) } | Select-Object -First 80 ThreatID,Resources); "
             "ConvertTo-Json -InputObject $items -Depth 3 -Compress")
    audit, output = command([str(POWERSHELL), "-NoProfile", "-NonInteractive", "-Command", query], stop)
    detections = None
    if audit == 0:
        try:
            data = json.loads(output.strip())
            if isinstance(data, list):
                detections = data[:80]
        except ValueError:
            pass
    report = {"kind": "defender", "scan_exit": code,
              "detections": None if detections is None else len(detections)}
    if code == 2 or detections:
        findings = []
        for record in detections or []:
            if not isinstance(record, dict):
                continue
            resources = record.get("Resources")
            for resource in (resources[:12] if isinstance(resources, list) and resources else [None]):
                path = None
                if isinstance(resource, str):
                    path = resource.split(":_", 1)[-1][:1024]
                findings.append(Finding("Microsoft Defender detection",
                                        f"Defender threat ID {record.get('ThreatID', 'unavailable')}. Review the detection in Windows Security Protection history.",
                                        path=path))
        if not findings:
            findings.append(Finding("Microsoft Defender reported a detection",
                                    "Review Windows Security → Protection history for the threat and affected resources."))
        return Result("review", "Defender needs review in Windows Security.", findings[:200], report)
    if detections is None:
        return Result("limited", "Quick scan returned. Detection history could not be read.", report=report)
    return Result("clear", "Defender quick scan completed · no recent detections reported.", report=report)


def scan_posture(update, stop, tools):
    if WINDOWS:
        checks = [
            ("Windows Firewall", [str(POWERSHELL), "-NoProfile", "-NonInteractive", "-Command",
                                  "$ErrorActionPreference='Stop'; (Get-NetFirewallProfile | Select-Object -ExpandProperty Enabled) -join ','"],
             lambda text: text.lower().split(",") == ["true", "true", "true"]),
            # Get-BitLockerVolume needs an administrator, so an ordinary session never got an
            # answer. File Explorer's volume property answers anyone: 1 is on and 3 is encrypting.
            # Every other value (2 off, 5 suspended, 0 on a Windows edition without BitLocker)
            # means the drive is not protected now.
            ("Drive encryption (BitLocker)", [str(POWERSHELL), "-NoProfile", "-NonInteractive", "-Command",
                                             "$ErrorActionPreference='Stop'; [string](New-Object -ComObject Shell.Application)"
                                             ".NameSpace($env:SystemDrive).Self.ExtendedProperty('System.Volume.BitLockerProtection')"],
             lambda text: text in {"1", "3"})]
    elif MAC:
        checks = [("FileVault", ["/usr/bin/fdesetup", "status"], lambda text: "filevault is on." in text.lower()),
                  ("Application Firewall", ["/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate"],
                   lambda text: "state = 1" in text.lower()),
                  ("Gatekeeper", ["/usr/sbin/spctl", "--status"], lambda text: "assessments enabled" in text.lower())]
    else:
        firewall = next((path for path in ("/usr/sbin/ufw", "/usr/bin/firewall-cmd") if Path(path).is_file()), "")
        checks = [("Firewall", [firewall, "status"] if firewall.endswith("ufw") else [firewall, "--state"],
                   lambda text: text.lower() == "running" or "status: active" in text.lower())]
    findings, gaps, controls = [], [], []
    for index, (name, argv, enabled) in enumerate(checks):
        update(index * 100 // len(checks), None, f"Checking {name}")
        if not argv[0]:
            gaps.append(name)
            controls.append({"name": name, "state": "unverified"})
            continue
        try:
            code, output = command(argv, stop)
        except (OSError, TimeoutError):
            gaps.append(name)
            controls.append({"name": name, "state": "unverified"})
            continue
        if code != 0 or not output.strip():
            if argv[0].endswith("firewall-cmd") and output.strip() == "not running":
                findings.append(Finding(name + " is inactive", "Review the host security settings."))
                controls.append({"name": name, "state": "off"})
            else:
                gaps.append(name)
                controls.append({"name": name, "state": "unverified"})
        elif not enabled(output.strip()):
            findings.append(Finding(name + " needs review", "The enabled state was not reported by the platform."))
            controls.append({"name": name, "state": "off"})
        else:
            controls.append({"name": name, "state": "on"})
    suffix = " · unavailable: " + ", ".join(gaps) if gaps else ""
    report = {"kind": "posture", "controls": controls}
    if findings:
        return Result("review", f"{len(findings)} security control(s) need review{suffix}", findings, report)
    if gaps:
        return Result("limited", f"Some security controls could not be verified{suffix}", report=report)
    return Result("clear", "Checked platform security controls are enabled.", report=report)


def scan_startup(update, stop, tools):
    if WINDOWS:
        paths = [Path(os.environ.get("APPDATA", str(HOME))) / "Microsoft/Windows/Start Menu/Programs/Startup",
                 Path(os.environ.get("ProgramData", r"C:\ProgramData")) / "Microsoft/Windows/Start Menu/Programs/Startup"]
    elif MAC:
        paths = [HOME / "Library/LaunchAgents", Path("/Library/LaunchAgents"), Path("/Library/LaunchDaemons")]
    else:
        paths = [Path(os.environ.get("XDG_CONFIG_HOME", str(HOME / ".config"))) / "autostart",
                 Path("/etc/xdg/autostart"), HOME / ".config/systemd/user", Path("/etc/systemd/system")]
    findings, checked, gaps, locations = [], 0, 0, []
    for index, directory in enumerate(paths):
        verify_cancel(stop)
        update(index * 100 // len(paths), None, f"Inspecting {directory.name}")
        location = {"path": str(directory)[:260], "entries": 0, "flagged": 0, "state": "checked"}
        locations.append(location)
        before = len(findings)
        try:
            with os.scandir(directory) as items:
                for count, item in enumerate(items):
                    verify_cancel(stop)
                    if count >= 1500:
                        gaps += 1
                        location["state"] = "truncated"
                        break
                    checked += 1
                    location["entries"] += 1
                    extension = Path(item.name).suffix.lower()
                    if ((WINDOWS and extension in {".vbs", ".js", ".ps1", ".cmd", ".bat"})
                            or (not WINDOWS and item.is_symlink()
                                and not Path(item.path).exists())):
                        findings.append(Finding(f"Startup entry · {item.name[:120]}",
                                                "Startup script or broken startup link. Review whether it is expected.",
                                                path=item.path, actionable=False))
        except FileNotFoundError:
            location["state"] = "missing"
        except OSError:
            gaps += 1
            location["state"] = "unreadable"
        location["flagged"] = len(findings) - before
    if WINDOWS:
        import winreg
        for hive, hive_name in ((winreg.HKEY_CURRENT_USER, "HKCU"), (winreg.HKEY_LOCAL_MACHINE, "HKLM")):
            for path in (r"Software\Microsoft\Windows\CurrentVersion\Run",
                         r"Software\Microsoft\Windows\CurrentVersion\RunOnce"):
                verify_cancel(stop)
                location = {"path": hive_name + "\\" + path, "entries": 0, "flagged": 0, "state": "checked"}
                locations.append(location)
                before = len(findings)
                try:
                    with winreg.OpenKey(hive, path) as key:
                        count = winreg.QueryInfoKey(key)[1]
                        if count > 500:
                            gaps += 1
                            location["state"] = "truncated"
                        for index in range(min(count, 500)):
                            verify_cancel(stop)
                            name, value, _ = winreg.EnumValue(key, index)
                            checked += 1
                            location["entries"] += 1
                            if isinstance(value, str) and re.search(r"(?i)\b(?:powershell|wscript|mshta)(?:\.exe)?\b", value):
                                findings.append(Finding(f"Registry startup entry · {name[:120]}",
                                                        "A script host is configured to run at sign-in.",
                                                        path=path + "\\" + name))
                except FileNotFoundError:
                    location["state"] = "missing"
                except OSError:
                    gaps += 1
                    location["state"] = "unreadable"
                location["flagged"] = len(findings) - before
    report = {"kind": "startup", "locations": locations, "entries": checked}
    if findings:
        return Result("review", f"{len(findings)} startup entries to review · {checked} entries inspected",
                      findings[:200], report)
    if gaps:
        return Result("limited", f"{checked} entries inspected · {gaps} startup locations have gaps.", report=report)
    return Result("clear", f"{checked} entries inspected in selected startup locations.", report=report)


def local_listeners():
    if MAC:
        # psutil's system-wide connection collector requires root on macOS.
        raise psutil.AccessDenied()
    return [(item.laddr.ip, item.laddr.port, item.pid) for item in psutil.net_connections(kind="tcp")
            if item.status == psutil.CONN_LISTEN and item.laddr]


def accessible_listeners(stop):
    try:
        return set(local_listeners()), not WINDOWS and not elevated()
    except (psutil.AccessDenied, OSError):
        if MAC:
            code, output = command(["/usr/sbin/lsof", "-nP", "-iTCP", "-sTCP:LISTEN", "-Fpn"], stop)
            if code not in {0, 1}:
                return set(), True
            listeners = set()
            pid = None
            for line in output.splitlines():
                if line.startswith("p") and line[1:].isdigit():
                    pid = int(line[1:])
                match = re.fullmatch(r"n(.*):(\d{1,5})", line)
                if match:
                    host = match[1].strip("[]")
                    listeners.add(("0.0.0.0" if host == "*" else host, int(match[2]), pid))
            return listeners, True
        return set(), True


def scan_network(update, stop, tools):
    update(0, None, "Reading local TCP listeners")
    listeners, partial = tools.listeners() if isinstance(tools, _ScanInventory) else accessible_listeners(stop)
    verify_cancel(stop)
    findings, exposed, local_only = [], [], 0
    update(65, 0, "Reviewing listener scope")
    for host, port, pid in sorted(listeners, key=lambda row: (row[0], row[1], row[2] or 0)):
        try:
            loopback = ip_address(host.split("%")[0]).is_loopback
        except ValueError:
            partial = True
            continue
        if loopback:
            local_only += 1
            continue
        findings.append(Finding(f"TCP {port} · non-loopback listener",
                                f"Bound to {host}. Review whether this listener is expected.", pid=pid))
        if len(exposed) < 60:
            try:
                program = psutil.Process(pid).name()[:80] if pid else ""
            except (psutil.Error, OSError, ValueError):
                program = ""
            exposed.append({"port": port, "host": host[:64], "pid": pid, "program": program})
    suffix = " · current-user visibility" if partial else ""
    report = {"kind": "network", "listeners": len(listeners), "local_only": local_only,
              "exposed": exposed, "partial": bool(partial)}
    if findings:
        return Result("review", f"{len(findings)} non-loopback listeners{suffix}", findings[:200], report)
    if partial:
        return Result("limited", "No exposed listeners in the visible inventory; coverage is limited.", report=report)
    return Result("clear", f"{len(listeners)} local TCP listener(s) reviewed.", report=report)


def _process_hashes(stop, read_processes):
    processes, _ = read_processes()
    hashes = {}
    paths = sorted({process["exe"] for process in processes if process["exe"]})
    gaps = sum(not process["exe"] for process in processes) + max(0, len(paths) - 96)
    remaining = 256 * 1024 * 1024
    for path in paths[:96]:
        verify_cancel(stop)
        try:
            file = Path(path)
            info = file.stat()
            if not stat.S_ISREG(info.st_mode) or info.st_size > min(remaining, 32 * 1024 * 1024):
                gaps += 1
                continue
            remaining -= info.st_size
            hashes[sha256_file(file, info.st_size)] = path
        except (OSError, ValueError):
            gaps += 1
    return hashes, gaps


class _ScanInventory:
    """One lazy snapshot per resource per run. Unrelated collectors run in parallel."""

    def __init__(self, stop, root=None, *, tripwire=False):
        self.root = root
        self.tripwire = tripwire

        def shared(collect, *args):
            lock = threading.Lock()
            snapshot = None

            def read():
                nonlocal snapshot
                with lock:
                    verify_cancel(stop)
                    if snapshot is None:
                        snapshot = collect(stop, *args)
                    return snapshot

            return read

        self.files = shared(file_scope)
        self.processes = shared(process_data)
        self.listeners = shared(accessible_listeners)
        self.hashes = shared(_process_hashes, self.processes)

        def sample(cancel):
            from .activity_checks import sample_activity
            from .intelligence import load

            self.indicators = load(root.parent)
            return sample_activity(cancel, self.processes, indicators=self.indicators.addresses)
        self.activity = shared(sample)


def scan_pack(update, stop, item, *, inventory=None):
    rules = checked_pack(item["path"], expected_sha256=item["sha256"])["rules"]
    types = {rule["type"] for rule in rules}
    update(0, None, "Preparing local indicator inventory")
    inventory = inventory or _ScanInventory(stop)
    processes, gaps = inventory.processes() if types & {"process_name", "process_sha256"} else ([], 0)
    names = {process["name"].casefold(): process for process in processes}
    hashes = {}
    ports = {}
    if "listen_port" in types:
        listeners, partial = inventory.listeners()
        gaps += partial
        ports = {port: pid for _, port, pid in listeners}
    if "process_sha256" in types:
        hashes, skipped = inventory.hashes()
        gaps += skipped
    findings = []
    dictionary = {"process_name": names, "process_sha256": hashes, "listen_port": ports}
    for index, rule in enumerate(rules, 1):
        verify_cancel(stop)
        kind, value = rule["type"], rule["value"]
        lookup = int(value) if kind == "listen_port" else value.casefold()
        if lookup in dictionary[kind]:
            process = names[lookup] if kind == "process_name" else None
            path = process["exe"] if process else hashes[lookup] if kind == "process_sha256" else None
            pid = process["pid"] if process else ports[lookup] if kind == "listen_port" else None
            findings.append(Finding(rule["title"], f"Local rule match · {kind.replace('_', ' ')}.",
                                    path=path, pid=pid))
        if index % 10 == 0 or index == len(rules):
            current = index * 100 // len(rules)
            update(35 + current * 64 // 100, current, "Evaluating local rules")
    report = {"kind": "pack", "rules": len(rules), "types": sorted(types), "matches": len(findings),
              "processes": len(processes), "gaps": int(gaps)}
    if findings:
        return Result("review", f"{len(findings)} rule matches" + (" · limited inventory" if gaps else ""),
                      findings[:200], report)
    if gaps:
        return Result("limited", "Rules evaluated with partial host visibility.", report=report)
    return Result("clear", f"{len(rules)} local indicator rules evaluated.", report=report)


def _activity_runner(update, stop, tools, key):
    from . import activity_checks

    if not isinstance(tools, _ScanInventory):
        tools = _ScanInventory(stop, tools.root)
    result = getattr(activity_checks, "scan_" + key)(update, stop, tools)
    if key == "botnet":
        result.report["sources"] = tools.indicators.sources
        result.report["indicators"] = len(tools.indicators.addresses)
        if not tools.indicators.addresses:
            result.report["gaps"] += 1
            if result.state == "clear":
                result.state = "limited"
            result.message += " · No current intelligence lists"
    return result


def scan_scripts(update, stop, tools):
    from .file_checks import scan_scripts as inspect_scripts
    return inspect_scripts(update, stop, tools)


def scan_persistence(update, stop, tools):
    from .file_checks import scan_persistence as inspect_launches
    return inspect_launches(update, stop, tools)


def scan_verification(update, stop, tools):
    from .verification import scan_verification as recheck
    return recheck(update, stop, tools)


def no_actions(progress):
    if progress.key != "verification" or not progress.result or progress.state != "limited":
        return False
    facts = progress.result.report
    return facts.get("receipts") == 0 and facts.get("gaps") == 0


RUNNERS = {"zero": scan_zero, "miner": scan_miners, "defender": scan_defender,
           "posture": scan_posture, "startup": scan_startup, "network": scan_network,
           "verification": scan_verification, "persistence": scan_persistence, "scripts": scan_scripts,
           "botnet": lambda u, s, t: _activity_runner(u, s, t, "botnet"),
           "behavior": lambda u, s, t: _activity_runner(u, s, t, "behavior"),
           "bandwidth": lambda u, s, t: _activity_runner(u, s, t, "bandwidth")}


class ScanBatch:
    def __init__(self, tools, stop, *, tripwire=False):
        self.tools, self.stop = tools, stop
        self.tripwire = tripwire
        if tripwire:
            self.scanners = tuple(s for s in BUILTINS if s.key in TRIPWIRE_KEYS)
            self.packs, self.advanced = {}, {}
        else:
            self._load_tools()
        self.progress = {scanner.key: Progress(scanner.key, state="waiting" if scanner.available else "unavailable",
                                             task="Ready to scan" if scanner.available else "Available on Windows")
                         for scanner in self.scanners}
        self.lock = threading.Lock()

    def _load_tools(self):
        tools = self.tools
        from .advanced import AdvancedTools, locate_clam

        self.packs = dict(tools.packs())
        advanced = AdvancedTools(tools.root.parent)
        self.advanced = {}
        for key, title, detail, glyph in (
            ("yara", "YARA-X", "File signature rules", "shield"),
            ("gitleaks", "Gitleaks", "Local credential exposure", "lock"),
            ("clam", "ClamAV", "Malware signature scanning", "shield"),
            ("osv", "OSV-Scanner", "Dependency advisories", "box"),
            ("osquery", "osquery", "Endpoint inventory", "cpu"),
            ("hayabusa", "Hayabusa", "Windows EVTX timeline", "radar"),
            ("lynis", "Lynis", "Host hardening audit", "lock"),
        ):
            present = (locate_clam(tools.root.parent) is not None if key == "clam"
                       else advanced.get(key) is not None or (advanced.root / f"{key}.json").is_file())
            if present:
                self.advanced[key] = Scanner(key, title, detail, glyph)
        self.scanners = (*BUILTINS, *self.advanced.values(),
                         *(Scanner(key, item["name"], item["repo"], "box") for key, item in self.packs.items()))

    def run(self, publish):
        inventory = _ScanInventory(self.stop, self.tools.root, tripwire=self.tripwire)

        def worker(scanner):
            key = scanner.key

            def update(overall, current, task):
                with self.lock:
                    self.progress[key] = Progress(key, "running", overall, current, task)
                    publish(dict(self.progress))

            try:
                verify_cancel(self.stop)
                from .requirements import blocker, needs

                unmet = blocker(needs(key, self.tools.root.parent, tools=self.tools))
                if unmet:
                    result = Result("limited", unmet)
                elif key in RUNNERS:
                    source = inventory if key in TRIPWIRE_KEYS or key == "network" else self.tools
                    result = RUNNERS[key](update, self.stop, source)
                elif key in self.advanced:
                    result = scan_advanced(update, self.stop, self.tools, key, inventory=inventory.files)
                else:
                    result = scan_pack(update, self.stop, self.packs[key], inventory=inventory)
            except Cancelled:
                result = Result("cancelled", "Scan cancelled.")
            except TimeoutError:
                result = Result("limited", "The scanner did not finish within its time limit.")
            except (OSError, ValueError, KeyError, TypeError, AttributeError, psutil.Error, subprocess.SubprocessError) as exc:
                message = str(exc)[:220] if not isinstance(exc, OSError) else "Required scanner input or command was unavailable."
                result = Result("error", message or "Scanner encountered an error.")
            with self.lock:
                overall = self.progress[key].overall if result.state == "cancelled" else 100
                current = 100 if result.state in {"clear", "review"} else None
                self.progress[key] = Progress(key, result.state, overall, current, result.message, result)
                publish(dict(self.progress))

        available = [scanner for scanner in self.scanners if scanner.available]
        with ThreadPoolExecutor(max_workers=min(2 if self.tripwire else 8, max(1, len(available)))) as workers:
            list(workers.map(worker, available))
        return dict(self.progress)


def public_report(scanners, state, *, finished):
    """Only fixed scanner identifiers, bounded counters and status cross into Angerona."""
    return {"schema": 1, "finished": finished, "scanners": [
        {"id": scanner.key, "state": state[scanner.key].state, "overall": state[scanner.key].overall,
         "current": state[scanner.key].current,
         "findings": sum(item.actionable or scanner.key in TRIPWIRE_KEYS or scanner.key == "startup"
                         for item in state[scanner.key].result.findings)
         if state[scanner.key].result else 0}
        for scanner in scanners
    ]}


def store_review(root, scanners, state):
    """Keep the most recent local review, including headless runs."""
    from dataclasses import fields

    from .storage import write_json

    def encode(value):
        # Serialize immutable records directly without deep-copying their trees.
        if isinstance(value, (Scanner, Finding, FileIdentity)):
            return {item.name: getattr(value, item.name) for item in fields(value)}
        return str(value)

    payload = {"schema": 1, "timestamp": time.time(), "scanners": list(scanners),
               "progress": {}}
    remaining = 550
    for key, progress in state.items():
        record = {field: getattr(progress, field) for field in ("state", "overall", "current", "task")}
        if progress.result:
            record["result"] = {"state": progress.result.state, "message": progress.result.message,
                                "findings": progress.result.findings[:remaining],
                                "report": progress.result.report if isinstance(progress.result.report, dict) else {}}
            remaining -= len(record["result"]["findings"])
        payload["progress"][key] = record
    write_json(root / "latest-review.json", payload, default=encode)


def load_review(root):
    try:
        report = read_json(root / "latest-review.json", 4 * 1024 * 1024)
        if report["schema"] != 1 or not 0 < len(report["scanners"]) <= 40:
            return None
        scanners = tuple(Scanner(**item) for item in report["scanners"])
        states = {}
        valid_states = {"clear", "review", "limited", "error", "unavailable"}
        for scanner in scanners:
            item = report["progress"][scanner.key]
            if item["state"] not in valid_states or not 0 <= item["overall"] <= 100:
                return None
            if values := item.get("result"):
                findings = []
                for raw in values["findings"]:
                    if scanner.key in TRIPWIRE_KEYS or scanner.key == "startup":
                        # Serialized observations never confer new response authority.
                        raw.update(actionable=False, file=None, process=None)
                    if info := raw.get("file"):
                        raw["file"] = FileIdentity(**dict(info, path=Path(info["path"])))
                    findings.append(Finding(**raw))
                facts = values.get("report")
                item["result"] = Result(values["state"], values["message"], findings,
                                        facts if isinstance(facts, dict) else {})
            states[scanner.key] = Progress(scanner.key, **item)
        return scanners, states, report["timestamp"]
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return None


def file_scope(stop):
    """Return a bounded list of regular local files in the user's scan folders."""
    home = Path.home().resolve()
    files, skipped, total, visited = [], 0, 0, 0
    folders_visited = 0

    def skip_directory(_error):
        nonlocal skipped
        skipped += 1

    for folder in (home / "Downloads", home / "Desktop"):
        try:
            mode = folder.lstat().st_mode
        except FileNotFoundError:
            continue
        except OSError as exc:
            skip_directory(exc)
            continue
        if not stat.S_ISDIR(mode):
            skipped += 1
            continue
        for directory, subdirs, names in os.walk(folder, onerror=skip_directory, followlinks=False):
            verify_cancel(stop)
            folders_visited += 1
            if folders_visited > 1200:
                return files, skipped + 1
            relative = Path(directory).relative_to(folder)
            subdirs[:] = [dir_name for dir_name in subdirs if not dir_name.startswith(".")]
            if len(relative.parts) >= 3:
                skipped += len(subdirs)
                subdirs.clear()
            for name in names:
                verify_cancel(stop)
                visited += 1
                if len(files) >= 850 or visited > 2500:
                    return files, skipped + 1
                path = Path(directory) / name
                try:
                    info = path.lstat()
                    if not stat.S_ISREG(info.st_mode) or "\n" in name or "\r" in name:
                        skipped += 1
                        continue
                    size = info.st_size
                    if size > min(24 * 1024 * 1024, 256 * 1024 * 1024 - total):
                        skipped += 1
                        continue
                    files.append(path)
                    total += size
                except OSError:
                    skipped += 1
    return files, skipped


def scan_advanced(update, stop, tools, key, *, inventory=None):
    from .advanced import AdvancedTools, MAX_EXTRACT, binary_limit, locate_clam
    from .response import user_file

    if elevated():
        return Result("limited", "This optional scanner requires an ordinary-user session.")
    data_root = tools.root.parent
    if key == "clam":
        binary = locate_clam(data_root)
        entry = {"binary": binary}
    else:
        entry = AdvancedTools(data_root).get(key)
        if not entry:
            return Result("limited", "The installed scanner files are unavailable.")
        binary = entry["binary"]
        if key in {"osv", "osquery", "hayabusa", "lynis"}:
            from .project_scans import scan

            return scan(key, entry, data_root, update, stop)
        if sha256_file(binary, binary_limit(key)) != entry["binary_sha256"]:
            return Result("error", "Scanner binary no longer matches its verified installation.")
    if binary is None:
        return Result("limited", "Install ClamAV to enable signature scanning.")
    update(0, None, "Indexing Downloads and Desktop")
    files, skipped = inventory() if inventory else file_scope(stop)
    if not files:
        return Result("limited", "No eligible files in Downloads and Desktop.")
    by_path = {str(path): path for path in files}
    findings = []
    with scratch_dir(key, data_root) as temp:
        work = Path(temp)
        if key == "gitleaks":
            # Scan numbered private snapshots of the bounded inventory. Tool
            # reports keep redacted content; only rule, original path and line
            # are accepted by Mini Scanner.
            samples = work / "files"
            samples.mkdir()
            by_name = {}
            staged = 0
            for index, path in enumerate(files):
                verify_cancel(stop)
                try:
                    if path.resolve(strict=True) != path:
                        skipped += 1
                        continue
                    with path.open("rb") as source:
                        data = source.read(24 * 1024 * 1024 + 1)
                    if len(data) > min(24 * 1024 * 1024, 256 * 1024 * 1024 - staged):
                        skipped += 1
                        continue
                    staged += len(data)
                    sample = samples / f"{index:04}" / path.name
                    sample.parent.mkdir()
                    sample.write_bytes(data)
                    by_name[str(sample.relative_to(samples))] = path
                    by_name[str(sample)] = path
                except (OSError, ValueError):
                    skipped += 1
            config = work / "rules.toml"
            config.write_text("[extend]\nuseDefault = true\n", encoding="utf-8")
            ignore = work / ".gitleaksignore"
            ignore.touch()
            report = work / "findings.json"
            update(35, None, "Checking local files for exposed credentials")
            status, _ = command([str(binary), "dir", "--config", str(config), "--gitleaks-ignore-path", str(ignore),
                                 "--redact=100", "--report-format", "json", "--report-path", str(report), "--no-banner",
                                 "--no-color", "--max-target-megabytes", "24", "--max-decode-depth", "0",
                                 "--ignore-gitleaks-allow", "--timeout", "85", str(samples)],
                                stop, work=work, timeout=100, budget=333 * 1024 * 1024)
            if status not in {0, 1} or (status == 1 and not report.is_file()):
                return Result("limited", "Gitleaks did not finish the bounded scan.")
            matches = read_json(report, MAX_REPORT) if report.is_file() else []
            if not isinstance(matches, list):
                return Result("limited", "Gitleaks did not return a complete matching report.")
            for item in matches[:200]:
                reported = str(item.get("File", ""))
                path = by_name.get(reported) or by_name.get(str(Path(reported).resolve()))
                if path is not None:
                    rule = str(item.get("RuleID", "potential credential"))[:100]
                    line = item.get("StartLine")
                    findings.append(Finding(f"Credential indicator · {rule}",
                                            f"Gitleaks matched a credential rule at line {line}." if type(line) is int else
                                            "Gitleaks matched a credential rule.", path=str(path)))
            if (status == 1 or matches) and not findings:
                return Result("limited", "Gitleaks reported a match that could not be linked to the scanned files.")
        else:
            listing = work / "targets.txt"
            listing.write_text("\n".join(by_path) + "\n", encoding="utf-8")
            if key == "yara":
                if sha256_file(entry["rules"], MAX_EXTRACT) != entry.get("rules_sha256"):
                    return Result("error", "The compiled signature rules failed integrity verification.")
                update(35, None, "Matching files against YARA Forge signatures")
                status, output = command([str(binary), "scan", "--compiled-rules", "--scan-list",
                                          "--output-format", "json", "--disable-console-logs", "--threads", "2",
                                          "--timeout", "110", str(entry["rules"]), str(listing)],
                                         stop, work=work, timeout=125)
                try:
                    matches = json.loads(output.strip()).get("matches")
                    if not isinstance(matches, list):
                        return Result("limited", "YARA-X did not return a complete matching report.")
                except (ValueError, AttributeError):
                    return Result("limited", "YARA-X did not return a complete matching report.")
                if status:
                    skipped += 1
                for item in matches[:200]:
                    if (path := by_path.get(item.get("file"))) is not None:
                        rule = str(item.get("rule", "YARA signature"))[:140]
                        findings.append(Finding(f"YARA rule matched · {rule}",
                                                "Local file matched a YARA Forge core rule. Review the rule and file provenance.",
                                                path=str(path), file=user_file(path) if len(findings) < 32 else None))
                if matches and not findings:
                    return Result("limited", "YARA-X reported matches that could not be linked to the scanned files.")
            else:
                update(35, None, "Matching files against ClamAV malware definitions")
                args = [str(binary), "--infected", "--no-summary", "--stdout", "--max-filesize=24M",
                        "--max-scansize=72M", "--max-scantime=15000", f"--file-list={listing}"]
                database = data_root / "advanced/clamav-db"
                if database.is_dir():
                    args.append(f"--database={database}")
                status, output = command(args, stop, work=work, timeout=145)
                if status not in {0, 1}:
                    return Result("limited", "ClamAV needs a usable signature database or could not finish.")
                for line in output.splitlines():
                    path_text, marker, reason = line.removesuffix(" FOUND").rpartition(": ")
                    if line.endswith(" FOUND") and marker and (path := by_path.get(path_text)) is not None:
                        findings.append(Finding(f"ClamAV detection · {reason[:140]}",
                                                "Local file matched a ClamAV malware signature.",
                                                path=str(path), file=user_file(path) if len(findings) < 32 else None))
                if status == 1 and not findings:
                    return Result("limited", "ClamAV reported a detection that could not be linked to the scanned files.")
    report = {"kind": "files", "files": len(files), "skipped": int(skipped), "matches": len(findings)}
    if findings:
        return Result("review", f"{len(findings)} match(es) in the local file scan"
                      + (" · scope limits applied" if skipped else ""), findings[:200], report)
    if skipped:
        return Result("limited", f"No matches among up to {len(files)} eligible files · some files were skipped.",
                      report=report)
    return Result("clear", f"No matches in {len(files)} files from Downloads and Desktop.", report=report)
