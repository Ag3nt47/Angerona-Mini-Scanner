"""Discover OS patches and install only the exact selection approved in the UI."""
from __future__ import annotations

import base64
from dataclasses import dataclass
import json
from pathlib import Path
import re
import sys
import threading
import time

from .scans import POWERSHELL, command, elevated
from .storage import read_json, write_json

MAC_UPDATE = "/usr/sbin/softwareupdate"
APT_PYTHON = "/usr/bin/python3"
APT_GET = "/usr/bin/apt-get"
PKEXEC = "/usr/bin/pkexec"


@dataclass(frozen=True)
class Patch:
    key: str
    title: str
    current: str
    offered: str
    source: str
    size: str = ""
    restart: str = "Check after installation"
    detail: str = ""


def provider():
    if sys.platform == "darwin":
        return "mac"
    if sys.platform == "win32":
        return "windows"
    return "apt" if Path(APT_GET).is_file() and Path(APT_PYTHON).is_file() else ""


def mac_patches(output, current):
    items = []
    pattern = r"^[ \t]*[*-][ \t]+Label:[ \t]*([^\r\n]+)\r?\n[ \t]+Title:[ \t]*([^\r\n]+)"
    for match in re.finditer(pattern, output, re.M):
        identifier = match[1].strip()
        if not re.fullmatch(r"[A-Za-z0-9][ -~]{0,199}", identifier):
            continue
        raw = match[2]

        def val(name):
            part = re.search(r"(?:^|,\s*)" + name + r":\s*([^,]+)", raw)
            return part[1].strip() if part else ""

        title = re.split(r",\s*(?:Version|Size|Recommended|Action):", raw, maxsplit=1)[0].strip()
        restart = "Required" if "restart" in val("Action").lower() else ("Required shutdown" if "shutdown" in val("Action").lower() else "Check after installation")
        items.append(Patch(identifier, title, current if title.startswith("macOS ") else "",
                           val("Version"), "Apple Software Update", val("Size"), restart, identifier))
    return items


WINDOWS_SCAN = r"""
$ErrorActionPreference='Stop'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$session = New-Object -ComObject Microsoft.Update.Session
$result = $session.CreateUpdateSearcher().Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
$rows = @($result.Updates | ForEach-Object {
  [pscustomobject]@{id=$_.Identity.UpdateID; revision=$_.Identity.RevisionNumber; title=$_.Title;
    size=$_.MaxDownloadSize; eula=$_.EulaAccepted; restart=[int]$_.InstallationBehavior.RebootBehavior;
    detail=($_.KBArticleIDs -join ', ')}
})
ConvertTo-Json -InputObject $rows -Compress -Depth 3
"""

# Query the distro's signed APT cache without modifying it.
APT_SCAN = r"""
import apt, json, re
cache = apt.Cache()
rows = []
for pkg in cache:
    if not pkg.is_installed or not pkg.is_upgradable or pkg.candidate is None:
        continue
    candidate = pkg.candidate
    if not re.fullmatch(r'[a-z0-9][a-z0-9+.-]*(?::[a-z0-9-]+)?', pkg.fullname):
        continue
    origins = sorted({(o.origin, o.archive, o.site) for o in candidate.origins
                      if o.trusted and o.origin in ('Debian', 'Ubuntu', 'UbuntuESMApps', 'UbuntuESM')
                      and o.archive.endswith('-security')})
    if origins:
        rows.append({'id': pkg.fullname, 'old': pkg.installed.version, 'version': candidate.version,
                     'source': '/'.join(origins[0]), 'size': candidate.size})
print(json.dumps(rows[:250]))
"""


def powershell_script(script):
    encoded = base64.b64encode(script.encode("utf-16le")).decode("ascii")
    return [str(POWERSHELL), "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded]


def size_text(number):
    return f"{number / 1024**2:.1f} MiB" if type(number) is int and number > 0 else ""


def discover(stop, run=command):
    current = provider()
    if current == "mac":
        status, output = run([MAC_UPDATE, "--list"], stop, timeout=180)
        if status:
            raise ValueError("Apple Software Update could not check for updates.")
        version_status, version_output = run(["/usr/bin/sw_vers", "-productVersion"], stop, timeout=15)
        return mac_patches(output, version_output.strip() if version_status == 0 else "")
    if current == "windows":
        status, raw = run(powershell_script(WINDOWS_SCAN), stop, timeout=180)
        if status:
            raise ValueError("Windows Update Agent could not check for updates.")
        patches = []
        for item in json.loads(raw.lstrip("\ufeff"))[:250]:
            if not re.fullmatch(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}", item["id"]):
                continue
            revision = int(item["revision"])
            kb = item["detail"]
            patch_id = f"{item['id']}:{revision}"
            restart = {0: "No restart flagged", 1: "Required", 2: "May be required"}.get(item["restart"], "Unknown")
            note = ("KB " + kb + " · " if kb else "") + ("License acceptance required in Windows Settings" if not item["eula"] else "License already accepted")
            patches.append(Patch(patch_id, item["title"], "", str(revision), "Windows Update", size_text(item["size"]), restart, note))
        return patches
    if current == "apt":
        status, raw = run([APT_PYTHON, "-I", "-c", APT_SCAN], stop, timeout=90)
        if status:
            raise ValueError("Install your distribution's python3-apt package to preview signed APT security updates.")
        return [Patch(item["id"], item["id"], item["old"], item["version"], item["source"],
                      size_text(item["size"]), detail="APT may update dependencies required by this patch.")
                for item in json.loads(raw)]
    raise ValueError("Patch discovery supports Apple Software Update, Windows Update, and signed Debian/Ubuntu APT security repositories.")


def mac_installer(key):
    if not re.fullmatch(r"[A-Za-z0-9][ -~]{0,199}", key):
        raise ValueError("Invalid Apple update label.")
    if elevated():
        return [MAC_UPDATE, "--install", key]
    # AppleScript asks macOS for authorization. The verified provider label is
    # still passed as one shell-quoted argument to a fixed system executable.
    script = 'on run argv\n do shell script "/usr/sbin/softwareupdate --install " & quoted form of item 1 of argv with administrator privileges\nend run'
    return ["/usr/bin/osascript", "-e", script, key]


def windows_installer(patch):
    identifier, revision = patch.key.split(":", 1)
    if not re.fullmatch(r"[0-9a-fA-F-]{36}", identifier) or not revision.isdecimal():
        raise ValueError("Invalid Windows Update identity.")
    if not patch.detail.endswith("License already accepted"):
        raise ValueError("This update requires license acceptance in Windows Settings.")
    script = f"""
$ErrorActionPreference='Stop'
$session = New-Object -ComObject Microsoft.Update.Session
$result = $session.CreateUpdateSearcher().Search("IsInstalled=0 and IsHidden=0 and UpdateID='{identifier}' and RevisionNumber={int(revision)}")
if ($result.Updates.Count -ne 1 -or !$result.Updates.Item(0).EulaAccepted) {{ exit 17 }}
$selected = New-Object -ComObject Microsoft.Update.UpdateColl
[void]$selected.Add($result.Updates.Item(0))
$dl = $session.CreateUpdateDownloader()
$dl.Updates = $selected
[void]$dl.Download()
if (!$selected.Item(0).IsDownloaded) {{ exit 18 }}
$installer = $session.CreateUpdateInstaller()
$installer.Updates = $selected
$installer.AllowSourcePrompts = $false
$result = $installer.Install()
if ($result.ResultCode -ne 2) {{ exit 19 }}
if ($result.RebootRequired) {{ exit 20 }}
exit 0
"""
    encoded = base64.b64encode(script.encode("utf-16le")).decode("ascii")
    if elevated():
        return powershell_script(script)
    elevated_script = ("$ErrorActionPreference='Stop'; $p=Start-Process -FilePath "
                       "(Join-Path $PSHOME 'powershell.exe') -ArgumentList "
                       f"@('-NoProfile','-NonInteractive','-EncodedCommand','{encoded}') -Verb RunAs -Wait -PassThru; exit $p.ExitCode")
    return powershell_script(elevated_script)


def install_patch(preview, stop, *, run=command, discover_current=discover):
    """Recheck the provider and preserve the exact package identity and version."""
    candidates = {item.key: item for item in discover_current(stop, run=run)}
    if candidates.get(preview.key) != preview:
        raise ValueError("This patch changed or is no longer offered. Refresh Patch Preview before approving it.")
    system = provider()
    if system == "mac":
        argv = mac_installer(preview.key)
    elif system == "windows":
        argv = windows_installer(preview)
    elif system == "apt":
        if (not re.fullmatch(r"[a-z0-9][a-z0-9+.-]*(?::[a-z0-9-]+)?", preview.key)
                or not re.fullmatch(r"[a-zA-Z0-9.:+~_-]+", preview.offered)):
            raise ValueError("Invalid exact APT package selection.")
        argv = [] if elevated() else [PKEXEC]
        if argv and not Path(PKEXEC).is_file():
            raise ValueError("APT installation requires the system's PolicyKit prompt.")
        argv += [APT_GET, "--only-upgrade", "--no-remove", "-y", "install", f"{preview.key}={preview.offered}"]
    else:
        raise ValueError("No supported patch installer is available.")
    status, output = run(argv, stop, timeout=3600)
    if system == "windows" and status == 20:
        return "Installed. Windows reports that a restart is required."
    if status:
        last = " ".join(output.split())[-300:]
        raise ValueError(f"Installation did not complete (exit {status}). {last}")
    return "Installer reported success. Refresh Patch Preview or check the OS update history for verification."


def history(root, patch, outcome):
    log = root / "patch-history.json"
    try:
        previous = read_json(log, 128 * 1024)
    except (OSError, ValueError):
        previous = []
    previous = previous if isinstance(previous, list) else []
    previous.append({"time": int(time.time()), "title": patch.title[:220], "version": patch.offered,
                     "source": patch.source[:220], "outcome": outcome[:400]})
    write_json(log, previous[-50:])
