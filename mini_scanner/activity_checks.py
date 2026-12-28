"""Three passive, short-window checks sharing a single scan-local sample.

The sampler retains process identities, counters and fixed evidence labels.
No packet contents, peer addresses or command lines are retained. A name or resource spike alone
cannot grant a response action or fire the optional tripwire.
"""
from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass, field
from ipaddress import ip_address
from itertools import islice
import os
from pathlib import Path
import stat
import subprocess
import sys
import time

import psutil

from . import scans
from .response import user_file, user_file_roots

MAX_PROCESSES = 512
MAX_CONNECTIONS = 4096
MAX_ARGUMENT_READS = 96
MAX_IDENTITIES = 3
MAX_IDENTITY_BYTES = 16 * 1024 * 1024
INTERVAL = 0.9
# These are labels for inquiry, never verdicts about the operator's intent.
RELAYS = {"honeygain", "packetstream", "packetstream_client", "earnapp",
          "traffmonetizer", "iproyal-pawns", "pawns-app", "proxyrack", "packetshare"}
BOT_LABELS = {"mirai", "gafgyt", "qakbot", "qbot", "trickbot", "moobot", "emotet", "zloader"}
READ_ERRORS = (psutil.Error, OSError, ValueError, subprocess.SubprocessError)


@dataclass
class _Observation:
    item: dict
    cpu_busy: bool = False
    gpu_compute: bool = False
    public: int = 0
    repeated: bool = False
    broad: bool = False
    pool: bool = False
    mining_options: bool = False


@dataclass
class _Sample:
    rows: list[_Observation] = field(default_factory=list)
    seconds: float = 0
    gaps: int = 0
    cpu_gaps: int = 0
    network_gaps: int = 0
    gpu_state: str = "unavailable"
    gpu_percent: int | None = None
    sent_bps: int | None = None
    received_bps: int | None = None
    steady_upload: bool = False
    feed_pids: set[int | None] = field(default_factory=set)


def _nvidia_tool():
    """Never select a program via PATH, the working directory or a user preference."""
    if sys.platform == "win32":
        import ctypes
        buf = ctypes.create_unicode_buffer(32768)
        length = ctypes.windll.kernel32.GetSystemDirectoryW(buf, len(buf))
        if 0 < length < len(buf):
            path = Path(buf.value) / "nvidia-smi.exe"
            if path.is_file() and path.resolve(strict=True) == path:
                return path
    elif sys.platform.startswith("linux"):
        path = Path("/usr/bin/nvidia-smi").resolve(strict=True)
        for entry in (path, *path.parents):
            info = entry.stat()
            if info.st_uid != 0 or info.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
                return None
        if path.is_file():
            return path
    return None


def _gpu(stop, sample):
    """GPU load is device-wide. A compute context only links a PID to the GPU."""
    try:
        tool = _nvidia_tool()
    except READ_ERRORS + (RuntimeError,):
        return set()
    if not tool:
        return set()
    sample.gpu_state = "partial"

    def query(field):
        code, output = scans.command([str(tool), field, "--format=csv,noheader,nounits"],
                                     stop, timeout=1.5)
        if code or len(output) > 16384:
            raise ValueError("GPU telemetry unavailable")
        return {int(line.strip()) for line in output.splitlines() if line.strip()}

    try:
        values = query("--query-gpu=utilization.gpu")
        if values and 0 <= min(values) <= max(values) <= 100:
            sample.gpu_percent = max(values)
        scans.verify_cancel(stop)
        pids = query("--query-compute-apps=pid")
        if len(pids) > MAX_PROCESSES or any(pid <= 0 for pid in pids):
            return set()
        if sample.gpu_percent is not None:
            sample.gpu_state = "sampled"
        return pids
    except READ_ERRORS:
        return set()


def _connected(stop):
    """Read the local socket table. On macOS, use the OS's unprivileged listing."""
    if sys.platform == "darwin":
        code, output = scans.command(["/usr/sbin/lsof", "-nP", "-iTCP", "-sTCP:ESTABLISHED",
                                       "-Fpn"], stop, timeout=2)
        if code not in (0, 1):
            raise ValueError("Socket inventory unavailable")
        pid = None
        for line in output.splitlines():
            if line.startswith("p") and line[1:].isdigit():
                pid = int(line[1:])
            elif line.startswith("n") and "->" in line:
                address, port = line.partition("->")[2].rsplit(":", 1)
                yield pid, address.strip("[]"), int(port)
        return
    for item in psutil.net_connections(kind="tcp"):
        if item.status == psutil.CONN_ESTABLISHED and item.raddr:
            yield item.pid, item.raddr.ip, item.raddr.port


def _peers(stop, pids, sample, indicators):
    peers = defaultdict(set)
    missing = False
    # A truncated first table cannot prove that a peer in the second table is new.
    comparable = True
    try:
        for index, (pid, host, port) in enumerate(_connected(stop)):
            scans.verify_cancel(stop)
            if index >= MAX_CONNECTIONS:
                comparable = False
                break
            try:
                address = ip_address(host.split("%")[0])
            except ValueError:
                comparable = False
                continue
            address = getattr(address, "ipv4_mapped", None) or address
            if not address.is_global or address.is_multicast:
                continue
            if indicators and str(address) in indicators:
                sample.feed_pids.add(pid if pid in pids else None)
            if pid in pids:
                peers[pid].add((address, port))
            else:
                missing = True
                if not pid:
                    comparable = False
    except READ_ERRORS:
        comparable = False
    sample.network_gaps += int(missing or not comparable)
    return peers, comparable


def _measure(stop, running):
    """One timestamped host network counter and cumulative per-process CPU reading."""
    readings = {}
    for pid, process in running.items():
        scans.verify_cancel(stop)
        try:
            value = process.cpu_times()
            readings[pid] = (time.monotonic(), value.user + value.system)
        except READ_ERRORS:
            pass
    try:
        io = psutil.net_io_counters(nowrap=False)
        if io is not None:
            return readings, (time.monotonic(), io.bytes_sent, io.bytes_recv)
    except READ_ERRORS:
        pass
    return readings, None


def _throughput(counters, sample):
    if None in counters:
        return
    rates = []
    for start, end in zip(counters, counters[1:]):
        elapsed = end[0] - start[0]
        if elapsed <= 0 or start[1] > end[1] or start[2] > end[2]:
            return  # New interface or counter reset, no meaningful rate.
        rates.append((end[1] - start[1]) / elapsed)
    first, last = counters[0], counters[-1]
    sample.sent_bps = int((last[1] - first[1]) / (last[0] - first[0]))
    sample.received_bps = int((last[2] - first[2]) / (last[0] - first[0]))
    sample.steady_upload = min(rates) >= 1024 * 1024


def _mining_options(args):
    """Reduce transient local arguments to independent mining-specific signals."""
    pool = options = False
    for arg in islice(args, 128):
        value = arg[:512].lower()
        target = value.partition("=")[2] if value.startswith("-") else value
        pool |= target.startswith(("stratum+tcp://", "stratum+ssl://", "stratum://"))
        options |= value.partition("=")[0] in {"--donate-level", "--randomx-mode", "--rig-id",
                                                "--coin", "--nicehash", "--mining-threads"}
    return pool, options


def _name(item):
    return scans.miner_name(item.get("exe") or item["name"])


def sample_activity(stop, processes, *, indicators=None):
    """Take two interruptible intervals. All three adapters use the same snapshot."""
    scans.verify_cancel(stop)
    inventory, unavailable = processes()
    sample = _Sample(gaps=unavailable + max(0, len(inventory) - MAX_PROCESSES))
    running = {}
    records = {}
    for item in inventory[:MAX_PROCESSES]:
        scans.verify_cancel(stop)
        pid = item.get("pid")
        if pid in (0, os.getpid()):
            continue
        try:
            if not pid or not item.get("create_time"):
                sample.gaps += 1
                continue
            process = psutil.Process(pid)
            if process.create_time() != item["create_time"]:
                sample.gaps += 1
                continue
            running[pid] = process
            records[pid] = {key: item.get(key) for key in ("pid", "name", "exe", "username", "create_time")}
        except READ_ERRORS:
            sample.gaps += 1

    # Some operating systems silently omit other users' sockets.
    if sys.platform != "win32" and not scans.elevated():
        sample.network_gaps += 1
    left, left_complete = _peers(stop, running, sample, indicators)
    start = time.monotonic()
    cpu, net = _measure(stop, running)
    counters = [net]
    busy = set(running)
    unreadable = set()
    gpu_pids = _gpu(stop, sample)
    for pause in (max(0, start + INTERVAL - time.monotonic()), INTERVAL):
        stop.wait(pause)
        scans.verify_cancel(stop)
        fresh, net = _measure(stop, running)
        counters.append(net)
        for pid in running:
            before, after = cpu.get(pid), fresh.get(pid)
            if not before or not after or after[0] - before[0] < INTERVAL / 2 or after[1] < before[1]:
                unreadable.add(pid)
                busy.discard(pid)
            elif (after[1] - before[1]) / (after[0] - before[0]) < 0.70:
                busy.discard(pid)
        cpu = fresh
    sample.cpu_gaps = len(unreadable)
    sample.seconds = round(time.monotonic() - start, 2)
    _throughput(counters, sample)
    right, right_complete = _peers(stop, running, sample, indicators)
    argument_reads = 0
    try:
        operator = psutil.Process().username()
    except READ_ERRORS:
        operator = None

    # Spend the bounded command-line budget on the best evidence first. A
    # large browser session must not crowd out busy or recognized programs.
    def priority(pid):
        return (_name(records[pid]) not in scans.MINER_NAMES, pid not in busy and pid not in gpu_pids)

    for pid in sorted(running, key=priority):
        scans.verify_cancel(stop)
        process = running[pid]
        item = records[pid]
        row = _Observation(item, pid in busy, pid in gpu_pids)
        first, last = left.get(pid, set()), right.get(pid, set())
        row.public = len(first | last)
        row.repeated = bool(first and last)
        # Short-window fan-out is a lead, including for software such as P2P clients.
        if left_complete and right_complete and len(first) >= 8 and len(last) >= 24:
            new_by_port = Counter(port for _, port in last - first)
            row.broad = max(new_by_port.values(), default=0) >= 24
        if row.cpu_busy or row.gpu_compute or row.public or _name(item) in scans.MINER_NAMES:
            if not operator or item["username"] != operator or argument_reads >= MAX_ARGUMENT_READS:
                sample.cpu_gaps += 1
            else:
                argument_reads += 1
                try:
                    row.pool, row.mining_options = _mining_options(process.cmdline())
                except READ_ERRORS:
                    sample.cpu_gaps += 1
        try:
            # Use a fresh object. psutil caches process creation time on its instances.
            live = psutil.Process(pid)
            if live.create_time() != item["create_time"]:
                sample.gaps += 1
                continue
            if (row.public or row.pool or _name(item) in scans.MINER_NAMES) and item.get("exe"):
                if live.exe() != item["exe"]:
                    sample.gaps += 1
                    continue
            sample.rows.append(row)
        except READ_ERRORS:
            sample.gaps += 1
    verified = {row.item["pid"] for row in sample.rows}
    sample.feed_pids = {pid if pid in verified else None for pid in sample.feed_pids}
    if gpu_pids - verified:
        sample.gpu_state = "partial"
    if not sample.rows:
        sample.gaps += 1
    return sample


def _identity(item):
    """Require same-user ownership and a second exact process observation."""
    try:
        path = Path(item.get("exe") or "")
        pid = item["pid"]
        if (pid <= 1 or pid in (os.getpid(), os.getppid()) or scans.elevated()
                or not item.get("username") or not path.is_absolute() or ".." in path.parts
                or not any(path.is_relative_to(root) for root in user_file_roots(Path.home().resolve()))
                or path.name.casefold() != item["name"].casefold()):
            return None
        process = psutil.Process(pid)
        if (process.create_time() != item["create_time"] or process.name() != item["name"]
                or process.exe() != item["exe"] or process.username() != item.get("username")
                or item.get("username") != psutil.Process().username()
                or path.stat(follow_symlinks=False).st_size > MAX_IDENTITY_BYTES):
            return None
        identity = user_file(path)
        if identity and process.is_running():
            return identity
    except READ_ERRORS + (RuntimeError,):
        pass
    return None


def _activity(update, stop, tools):
    scans.verify_cancel(stop)
    update(5, None, "Sampling local activity")
    sample = tools.activity() if hasattr(tools, "activity") else sample_activity(
        stop, lambda: scans.process_data(stop))
    scans.verify_cancel(stop)
    update(85, 85, "Checking the shared activity sample")
    return sample


def _identity_budget():
    """Limit actual attempts per guard. Review-only observations spend nothing."""
    remaining = MAX_IDENTITIES

    def admit(item):
        nonlocal remaining
        if remaining:
            remaining -= 1
            return _identity(item)
        return None

    return admit


def _add(findings, row, title, detail, *, strong=False, admit=None):
    # Never offer to kill a script host or remove an interpreter. Even a feed
    # match lacks evidence of which program initiated or intended the contact.
    item = row.item
    identity = admit(item) if strong and admit else None
    findings.append(scans.Finding(f"{title} · PID {item['pid']}", detail,
                                  pid=item["pid"], path=item.get("exe"),
                                  process=item if identity else None, file=identity,
                                  actionable=identity is not None, tripwire=strong))


def _result(kind, sample, findings, gaps, **fields):
    omitted = max(0, len(findings) - 100)
    report = dict(kind=kind, checked=len(sample.rows), matches=len(findings), gaps=gaps,
                  seconds=sample.seconds, omitted=omitted, **fields)
    if findings:
        # Ensure a high-confidence indicator survives the presentation limit.
        findings.sort(key=lambda item: (not item.tripwire, not item.actionable))
        message = ("1 observation to review" if len(findings) == 1
                   else f"{len(findings)} observations to review")
        if gaps:
            message += " · partial visibility"
        if omitted:
            message += f" · {omitted} omitted"
        return scans.Result("review", message, findings[:100], report)
    if gaps:
        return scans.Result("limited", "No matching activity in the visible sample. Coverage is limited.", report=report)
    return scans.Result("clear", "No matching activity in this short sample.", report=report)


def scan_behavior(update, stop, tools):
    sample = _activity(update, stop, tools)
    findings = []
    admit = _identity_budget()
    for row in sample.rows:
        scans.verify_cancel(stop)
        known = _name(row.item) in scans.MINER_NAMES
        # GPU-wide utilization is deliberately not attributed to individual PIDs.
        strong = (row.pool and (known or row.mining_options)) or (known and row.mining_options)
        if not strong and not ((row.cpu_busy or row.gpu_compute) and (known or row.pool)):
            continue
        evidence = [label for value, label in (
            (known, "Recognized miner name"), (row.cpu_busy, "CPU busy in both intervals"),
            (row.gpu_compute, "NVIDIA compute context"), (row.pool, "mining pool protocol"),
            (row.mining_options, "mining options")) if value]
        _add(findings, row, "Possible mining activity",
             ", ".join(evidence) + ". Check whether mining is authorized.",
             strong=strong, admit=admit if known else None)
    result = _result(
        "behavior", sample, findings, sample.gaps + sample.cpu_gaps + int(sample.gpu_state == "partial"),
        busy_cpu=sum(row.cpu_busy for row in sample.rows), gpu_state=sample.gpu_state,
        gpu_percent=sample.gpu_percent, gpu_processes=sum(row.gpu_compute for row in sample.rows))
    if sample.gpu_state != "sampled":
        result.message += f" · NVIDIA telemetry {sample.gpu_state}"
    return result


def scan_botnet(update, stop, tools):
    sample = _activity(update, stop, tools)
    findings = []
    admit = _identity_budget()
    for pid in sorted(sample.feed_pids, key=lambda value: value or -1):
        scans.verify_cancel(stop)
        label = f"PID {pid}" if pid else "owner unavailable"
        findings.append(scans.Finding(f"Botnet indicator contact · {label}",
            "A public TCP peer matched the local indicator list. Shared hosting or unrelated "
            "traffic is possible. Investigate the connection before acting.",
            pid=pid, actionable=False, tripwire=True))
    for row in sample.rows:
        scans.verify_cancel(stop)
        known = _name(row.item) in BOT_LABELS
        if row.broad or known and row.public:
            reason = []
            if known:
                reason.append("Executable name associated with a bot family")
            if row.broad:
                reason.append("many new public peers on the same port")
            _add(findings, row, "Review public TCP activity",
                 ", ".join(reason) + f". Observed {row.public} public endpoints. "
                 "Legitimate network clients can have similar patterns.",
                 strong=known and row.broad, admit=admit if known else None)
    return _result("botnet", sample, findings, sample.gaps + sample.network_gaps,
                   feed_matches=len(sample.feed_pids), public_connections=sum(row.public for row in sample.rows),
                   public_processes=sum(bool(row.public) for row in sample.rows),
                   broad_peers=sum(row.broad for row in sample.rows))


def scan_bandwidth(update, stop, tools):
    sample = _activity(update, stop, tools)
    findings = []
    admit = _identity_budget()
    for row in sample.rows:
        scans.verify_cancel(stop)
        relay = _name(row.item) in RELAYS
        if relay and row.public:
            _add(findings, row, "Bandwidth sharing application",
                 "Recognized relay program with public TCP activity. Confirm you opted in. "
                 "Device throughput cannot establish how much data this program transferred.",
                 strong=row.repeated, admit=admit)
        elif row.broad and sample.steady_upload:
            _add(findings, row, "Review network usage",
                 "Many new public peers coincided with sustained device uploads. "
                 "This may be a legitimate client. Upload volume cannot be assigned to this PID.")
    return _result("bandwidth", sample, findings,
                   sample.gaps + sample.network_gaps + int(sample.sent_bps is None),
                   sent_bps=sample.sent_bps, received_bps=sample.received_bps,
                   steady_upload=sample.steady_upload,
                   proxy_processes=sum(_name(row.item) in RELAYS for row in sample.rows))
