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
import subprocess
import sys
import tempfile
import threading
import time

import psutil

from .response import FileIdentity, user_file
from .storage import read_json, sha256_file
from .tools import MAX_PACK, Tools, checked_pack

WINDOWS = sys.platform == "win32"
MAC = sys.platform == "darwin"
HOME = Path.home()
POWERSHELL = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32/WindowsPowerShell/v1.0/powershell.exe"
MAX_REPORT = 8 * 1024 * 1024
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
)


@dataclass(frozen=True)
class Finding:
    title: str
    detail: str
    process: dict | None = None
    actionable: bool = True
    path: str | None = None
    pid: int | None = None
    file: FileIdentity | None = None


@dataclass
class Result:
    state: str
    message: str
    findings: list[Finding] = field(default_factory=list)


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
    total = 0
    for path in root.rglob("*"):
        try:
            if path.is_file() and not path.is_symlink():
                total += path.stat().st_size
        except FileNotFoundError:
            continue
        if total > budget:
            break
    return total


def command(argv, stop, *, timeout=20, work=None, budget=None, on_output=None):
    verify_cancel(stop)
    deadline = time.monotonic() + timeout
    engine_log = work / "engine-output.log" if work and "--zero-engine" in argv else None
    if engine_log:
        argv = [*argv, "--mini-output", str(engine_log)]
    with (engine_log.open("w+b") if engine_log else tempfile.TemporaryFile(dir=work)) as output:
        offset = 0
        fragment = b""
        env = None
        if work is not None:
            env = dict(os.environ, TMPDIR=str(work), TEMP=str(work), TMP=str(work),
                       PYTHONNOUSERSITE="1", PYINSTALLER_RESET_ENVIRONMENT="1")
        with subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.STDOUT,
                              cwd=work, env=env, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)) as child:
            try:
                while child.poll() is None:
                    if stop.wait(0.25):
                        raise Cancelled()
                    if time.monotonic() >= deadline:
                        raise TimeoutError("The scan exceeded its time limit.")
                    if os.fstat(output.fileno()).st_size > 2 * 1024 * 1024:
                        raise ValueError("Scanner output exceeded its size limit.")
                    if on_output and engine_log:
                        with engine_log.open("rb") as live:
                            live.seek(offset)
                            fresh = live.read(65_536)
                            offset = live.tell()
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
            output.seek(0)
            raw = output.read(2 * 1024 * 1024 + 1)
            if len(raw) > 2 * 1024 * 1024:
                raise ValueError("Scanner output exceeded its size limit.")
            return child.returncode, raw.decode("utf-8", errors="replace")


def zero_version(value, expected):
    return value in {expected, expected + " (single-file build)", expected + " (program build)"}


def describe_zero(path, expected, stop):
    if elevated():
        raise ValueError("Run Mini Scanner as an ordinary user to update Zero Breach.")
    with tempfile.TemporaryDirectory(prefix="mini-zero-probe-") as tmp:
        code, output = command(app_command("--zero-engine", str(path), "--describe", "--no-pause"),
                               stop, work=Path(tmp), timeout=35)
    description = json.loads(output)
    if (code != 0 or description.get("schema_version") != "1.6"
            or not zero_version(description.get("tool", {}).get("version"), expected)
            or description.get("tool", {}).get("name") != "zero-breach-toolkit"):
        raise ValueError("This Zero Breach release uses an unsupported scanner contract.")


def scan_zero(update, stop, tools):
    if elevated():
        return Result("limited", "Zero Breach requires an ordinary-user session.")
    update(0, None, "Verifying engine")
    engine, version = tools.zero_engine()
    with tempfile.TemporaryDirectory(prefix="mini-zero-") as temp:
        work = Path(temp)
        if shutil.disk_usage(work).free < 3 * 1024 ** 3:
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

        code, _ = command(app_command("--zero-engine", str(engine), "--no-menu", "--no-pause",
                                     "--no-banner", "--no-version-check", "--scan-type", "default",
                                     "--indicator-cache", str(work / "cache"), "--no-feeds",
                                     "--json", str(report)),
                          stop, work=work, timeout=480, budget=256 * 1024 * 1024, on_output=on_output)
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
    if counts[0]:
        summary = f"{counts[0]} spyware indicator(s) to review"
        return Result("review", summary + (" · coverage gaps" if gaps else ""), findings)
    if gaps:
        return Result("limited", "Zero Breach reported coverage gaps.", findings)
    return Result("clear", "Completed within the recorded Zero Breach coverage.", findings)


def miner_name(name):
    return Path(name).name.lower().removesuffix(".exe")


def process_data(stop):
    processes = []
    unavailable = 0
    for process in psutil.process_iter(["name", "exe", "create_time", "username", "pid"]):
        verify_cancel(stop)
        item = process.info
        if item.get("name"):
            processes.append(item)
        else:
            unavailable += 1
    return processes, unavailable


def scan_miners(update, stop, tools):
    update(0, None, "Reading process inventory")
    processes, unavailable = process_data(stop)
    findings = []
    for index, item in enumerate(processes, 1):
        verify_cancel(stop)
        if any(miner_name(name) in MINER_NAMES for name in (item["name"], item["exe"] or "")):
            findings.append(Finding(f"Mining-related process · {item['name'][:100]}",
                                    f"Executable or process name matches the known miner name inventory.",
                                    item, path=item["exe"], pid=item["pid"],
                                    file=user_file(item["exe"]) if item["exe"] and len(findings) < 32 else None))
        if index % 20 == 0 or index == len(processes):
            current = index * 100 // max(1, len(processes))
            update(30 + current * 69 // 100, current, "Matching known miner signatures")
    if findings:
        return Result("review", f"{len(findings)} mining-related process(es) to review", findings[:200])
    if unavailable or not processes:
        return Result("limited", f"{len(processes)} processes inspected · {unavailable} unreadable.")
    return Result("clear", f"No known miner names among {len(processes)} accessible processes.")


def stop_miner(item, *, expected_hash=None, force=False):
    if elevated() or item.get("pid") in {0, 1, os.getpid(), os.getppid()}:
        raise ValueError("This process cannot be stopped from Mini Scanner.")
    process = psutil.Process(item["pid"])
    if (not process.is_running() or process.create_time() != item.get("create_time")
            or process.username() != psutil.Process().username() or process.exe() != item.get("exe")
            or process.name() != item.get("name")):
        raise ValueError("The current process identity or owner did not match the scan.")
    if expected_hash is None and not any(miner_name(n) in MINER_NAMES for n in (process.name(), process.exe())):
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
    code, _ = command([str(exe), "-Scan", "-ScanType", "1"], stop, timeout=1800)
    if code not in {0, 2}:
        return Result("limited", f"Defender returned exit code {code}. Review Windows Security.")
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
        return Result("review", "Defender needs review in Windows Security.", findings[:200])
    if detections is None:
        return Result("limited", "Quick scan returned. Detection history could not be read.")
    return Result("clear", "Defender quick scan completed · no recent detections reported.")


def scan_posture(update, stop, tools):
    if WINDOWS:
        checks = [
            ("Windows Firewall", [str(POWERSHELL), "-NoProfile", "-NonInteractive", "-Command",
                                  "$ErrorActionPreference='Stop'; (Get-NetFirewallProfile | Select-Object -ExpandProperty Enabled) -join ','"],
             lambda text: text.lower().split(",") == ["true", "true", "true"]),
            ("BitLocker", [str(POWERSHELL), "-NoProfile", "-NonInteractive", "-Command",
                           "$ErrorActionPreference='Stop'; (Get-BitLockerVolume -MountPoint $env:SystemDrive).ProtectionStatus"],
             lambda text: text.lower() in {"on", "1"})]
    elif MAC:
        checks = [("FileVault", ["/usr/bin/fdesetup", "status"], lambda text: "filevault is on." in text.lower()),
                  ("Application Firewall", ["/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate"],
                   lambda text: "state = 1" in text.lower()),
                  ("Gatekeeper", ["/usr/sbin/spctl", "--status"], lambda text: "assessments enabled" in text.lower())]
    else:
        firewall = next((path for path in ("/usr/sbin/ufw", "/usr/bin/firewall-cmd") if Path(path).is_file()), "")
        checks = [("Firewall", [firewall, "status"] if firewall.endswith("ufw") else [firewall, "--state"],
                   lambda text: text.lower() == "running" or "status: active" in text.lower())]
    findings, gaps = [], []
    for index, (name, argv, enabled) in enumerate(checks):
        update(index * 100 // len(checks), None, f"Checking {name}")
        if not argv[0]:
            gaps.append(name)
            continue
        try:
            code, output = command(argv, stop)
        except (OSError, TimeoutError):
            gaps.append(name)
            continue
        if code != 0 or not output.strip():
            if argv[0].endswith("firewall-cmd") and output.strip() == "not running":
                findings.append(Finding(name + " is inactive", "Review the host security settings."))
            else:
                gaps.append(name)
        elif not enabled(output.strip()):
            findings.append(Finding(name + " needs review", "The enabled state was not reported by the platform."))
    suffix = " · unavailable: " + ", ".join(gaps) if gaps else ""
    if findings:
        return Result("review", f"{len(findings)} security control(s) need review{suffix}", findings)
    if gaps:
        return Result("limited", f"Some security controls could not be verified{suffix}")
    return Result("clear", "Checked platform security controls are enabled.")


def scan_startup(update, stop, tools):
    if WINDOWS:
        paths = [Path(os.environ.get("APPDATA", str(HOME))) / "Microsoft/Windows/Start Menu/Programs/Startup",
                 Path(os.environ.get("ProgramData", r"C:\ProgramData")) / "Microsoft/Windows/Start Menu/Programs/Startup"]
    elif MAC:
        paths = [HOME / "Library/LaunchAgents", Path("/Library/LaunchAgents"), Path("/Library/LaunchDaemons")]
    else:
        paths = [Path(os.environ.get("XDG_CONFIG_HOME", str(HOME / ".config"))) / "autostart",
                 Path("/etc/xdg/autostart"), HOME / ".config/systemd/user", Path("/etc/systemd/system")]
    findings, checked, gaps = [], 0, 0
    for index, directory in enumerate(paths):
        verify_cancel(stop)
        update(index * 100 // len(paths), None, f"Inspecting {directory.name}")
        try:
            with os.scandir(directory) as items:
                for count, item in enumerate(items):
                    verify_cancel(stop)
                    if count >= 1500:
                        gaps += 1
                        break
                    checked += 1
                    extension = Path(item.name).suffix.lower()
                    if ((WINDOWS and extension in {".vbs", ".js", ".ps1", ".cmd", ".bat"})
                            or (not WINDOWS and item.is_symlink()
                                and not Path(item.path).exists())):
                        findings.append(Finding(f"Startup entry · {item.name[:120]}",
                                                "Startup script or broken startup link. Review whether it is expected.",
                                                path=item.path, file=user_file(item.path) if len(findings) < 32 else None))
        except FileNotFoundError:
            continue
        except OSError:
            gaps += 1
    if WINDOWS:
        import winreg
        for hive in (winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE):
            for path in (r"Software\Microsoft\Windows\CurrentVersion\Run",
                         r"Software\Microsoft\Windows\CurrentVersion\RunOnce"):
                verify_cancel(stop)
                try:
                    with winreg.OpenKey(hive, path) as key:
                        for index in range(min(winreg.QueryInfoKey(key)[1], 500)):
                            name, value, _ = winreg.EnumValue(key, index)
                            checked += 1
                            if isinstance(value, str) and re.search(r"(?i)\b(?:powershell|wscript|mshta)(?:\.exe)?\b", value):
                                findings.append(Finding(f"Registry startup entry · {name[:120]}",
                                                        "A script host is configured to run at sign-in.",
                                                        path=path + "\\" + name))
                except FileNotFoundError:
                    continue
                except OSError:
                    gaps += 1
    if findings:
        return Result("review", f"{len(findings)} startup entries to review · {checked} entries inspected", findings[:200])
    if gaps:
        return Result("limited", f"{checked} entries inspected · {gaps} startup locations have gaps.")
    return Result("clear", f"{checked} entries inspected in selected startup locations.")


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
    listeners, partial = accessible_listeners(stop)
    verify_cancel(stop)
    findings = []
    update(65, 0, "Reviewing listener scope")
    for host, port, pid in sorted(listeners, key=lambda row: (row[0], row[1], row[2] or 0)):
        try:
            loopback = ip_address(host.split("%")[0]).is_loopback
        except ValueError:
            partial = True
            continue
        if not loopback:
            findings.append(Finding(f"TCP {port} · non-loopback listener",
                                    f"Bound to {host}. Review whether this listener is expected.", pid=pid))
    suffix = " · current-user visibility" if partial else ""
    if findings:
        return Result("review", f"{len(findings)} non-loopback listeners{suffix}", findings[:200])
    if partial:
        return Result("limited", "No exposed listeners in the visible inventory; coverage is limited.")
    return Result("clear", f"{len(listeners)} local TCP listener(s) reviewed.")


def scan_pack(update, stop, item):
    if sha256_file(item["path"], MAX_PACK) != item["sha256"]:
        raise ValueError("The installed rule pack no longer matches its recorded digest.")
    rules = checked_pack(item["path"])["rules"]
    types = {rule["type"] for rule in rules}
    update(0, None, "Preparing local indicator inventory")
    processes, gaps = process_data(stop) if types & {"process_name", "process_sha256"} else ([], 0)
    names = {process["name"].casefold(): process for process in processes}
    hashes = {}
    ports = {}
    if "listen_port" in types:
        listeners, partial = accessible_listeners(stop)
        gaps += partial
        ports = {port: pid for _, port, pid in listeners}
    if "process_sha256" in types:
        paths = sorted({process["exe"] for process in processes if process["exe"]})
        gaps += sum(not process["exe"] for process in processes) + max(0, len(paths) - 96)
        remaining = 256 * 1024 * 1024
        for path in paths[:96]:
            verify_cancel(stop)
            try:
                file = Path(path)
                stat = file.stat()
                if not file.is_file() or stat.st_size > min(remaining, 32 * 1024 * 1024):
                    gaps += 1
                    continue
                remaining -= stat.st_size
                hashes[sha256_file(file, stat.st_size)] = path
            except (OSError, ValueError):
                gaps += 1
    findings = []
    for index, rule in enumerate(rules, 1):
        verify_cancel(stop)
        kind, value = rule["type"], rule["value"]
        dictionary = {"process_name": names, "process_sha256": hashes, "listen_port": ports}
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
    if findings:
        return Result("review", f"{len(findings)} rule matches" + (" · limited inventory" if gaps else ""), findings[:200])
    if gaps:
        return Result("limited", "Rules evaluated with partial host visibility.")
    return Result("clear", f"{len(rules)} local indicator rules evaluated.")


RUNNERS = {"zero": scan_zero, "miner": scan_miners, "defender": scan_defender,
           "posture": scan_posture, "startup": scan_startup, "network": scan_network}


class ScanBatch:
    def __init__(self, tools, stop):
        self.tools, self.stop = tools, stop
        self.packs = dict(tools.packs())
        self.scanners = (*BUILTINS, *(Scanner(key, item["name"], item["repo"], "box")
                                     for key, item in self.packs.items()))
        self.progress = {scanner.key: Progress(scanner.key, state="waiting" if scanner.available else "unavailable",
                                             task="Ready to scan" if scanner.available else "Available on Windows")
                         for scanner in self.scanners}
        self.lock = threading.Lock()

    def run(self, publish):
        def worker(scanner):
            key = scanner.key

            def update(overall, current, task):
                with self.lock:
                    self.progress[key] = Progress(key, "running", overall, current, task)
                    publish(dict(self.progress))

            try:
                verify_cancel(self.stop)
                result = (RUNNERS[key](update, self.stop, self.tools) if key in RUNNERS
                          else scan_pack(update, self.stop, self.packs[key]))
            except Cancelled:
                result = Result("cancelled", "Scan cancelled.")
            except (OSError, ValueError, TimeoutError, KeyError, TypeError, AttributeError, psutil.Error, subprocess.SubprocessError) as exc:
                message = str(exc)[:220] if not isinstance(exc, OSError) else "Required scanner input or command was unavailable."
                result = Result("error", message or "Scanner encountered an error.")
            with self.lock:
                overall = self.progress[key].overall if result.state == "cancelled" else 100
                current = 100 if result.state in {"clear", "review"} else None
                self.progress[key] = Progress(key, result.state, overall, current, result.message, result)
                publish(dict(self.progress))

        available = [scanner for scanner in self.scanners if scanner.available]
        with ThreadPoolExecutor(max_workers=min(8, len(available))) as workers:
            list(workers.map(worker, available))
        return dict(self.progress)


def public_report(scanners, state, *, finished):
    """Only fixed scanner identifiers, bounded counters and status cross into Angerona."""
    return {"schema": 1, "finished": finished, "scanners": [
        {"id": scanner.key, "state": state[scanner.key].state, "overall": state[scanner.key].overall,
         "current": state[scanner.key].current,
         "findings": sum(item.actionable for item in state[scanner.key].result.findings)
         if state[scanner.key].result else 0}
        for scanner in scanners
    ]}


def store_review(root, scanners, state):
    """Keep the most recent local review, including headless runs."""
    from dataclasses import asdict

    from .storage import write_json

    payload = {"schema": 1, "timestamp": time.time(), "scanners": [asdict(scanner) for scanner in scanners],
               "progress": {}}
    remaining = 550
    for key, progress in state.items():
        record = {field: getattr(progress, field) for field in ("state", "overall", "current", "task")}
        if progress.result:
            record["result"] = {"state": progress.result.state, "message": progress.result.message,
                                "findings": [asdict(item) for item in progress.result.findings[:remaining]]}
            remaining -= len(record["result"]["findings"])
        payload["progress"][key] = record
    # File identities contain Path values. Preserve paths as strings on disk.
    normalized = json.loads(json.dumps(payload, default=str))
    write_json(root / "latest-review.json", normalized)


def load_review(root):
    try:
        report = read_json(root / "latest-review.json", 4 * 1024 * 1024)
        if report["schema"] != 1 or not 0 < len(report["scanners"]) <= 32:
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
                    if info := raw.get("file"):
                        raw["file"] = FileIdentity(**dict(info, path=Path(info["path"])))
                    findings.append(Finding(**raw))
                item["result"] = Result(values["state"], values["message"], findings)
            states[scanner.key] = Progress(scanner.key, **item)
        return scanners, states, report["timestamp"]
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return None
