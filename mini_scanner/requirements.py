"""What each scanner needs before it can run, and what Mini Scanner supplies by itself.

`needs` lists a scanner's requirements and whether each is met. A need that Mini Scanner can
supply names its `fix`, and `supply` installs it: a verified reinstall of a managed scanner, or
ClamAV's signature database fetched by ClamAV's own updater.
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import shutil
import sys

GIB = 1024 ** 3
SIGNATURES = ("main.cvd", "main.cld", "daily.cvd", "daily.cld")
# ClamAV's main and daily databases together; a download past this is not a signature database.
SIGNATURE_BUDGET = 900 * 1024 ** 2
SIGNATURE_TIMEOUT = 20 * 60


@dataclass(frozen=True)
class Need:
    name: str
    met: bool
    detail: str
    fix: str = ""  # "": only the person can supply it. "reinstall" or "signatures": Mini Scanner can.
    blocks: bool = True  # False: the scan still runs, with less coverage


def clam_database(binary, data_root):
    """Where ClamAV's signatures are: Mini Scanner's own copy, or the installation's."""
    for folder in (data_root / "advanced/clamav-db", binary.parent / "database",
                   binary.parent.parent / "share/clamav", binary.parent.parent / "var/lib/clamav",
                   Path("/var/lib/clamav")):
        try:
            if any((folder / name).is_file() for name in SIGNATURES):
                return folder
        except OSError:
            continue
    return None


def clam_updater(binary):
    updater = binary.with_name("freshclam.exe" if sys.platform == "win32" else "freshclam")
    return updater if updater.is_file() else None


def _managed(key, data_root):
    from .advanced import AdvancedTools, CURATED, binary_limit, binary_name
    from .archives import tree_digest
    from .storage import sha256_file

    name = CURATED[key][0]
    tools = AdvancedTools(data_root)
    entry = tools.get(key)
    if entry is None:
        recorded = (tools.root / f"{key}.json").is_file()
        return [Need(f"{name} program", False,
                     "Its files are missing from this computer." if recorded else "Not installed.",
                     "reinstall" if recorded else "")]
    try:
        if key in {"lynis", "hayabusa"}:
            intact = tree_digest(entry["binary"].parent) == entry.get("tree")
        else:
            intact = sha256_file(entry["binary"], binary_limit(key)) == entry.get("binary_sha256")
        if intact and key == "yara":
            from .advanced import MAX_EXTRACT
            intact = sha256_file(entry["rules"], MAX_EXTRACT) == entry.get("rules_sha256")
    except (OSError, ValueError):
        intact = False
    included = {"yara": " with its compiled YARA Forge rules",
                "hayabusa": " with its detection rules and configuration"}.get(key, "")
    return [Need(f"{name} program{included}", intact,
                 f"Verified · {', '.join(entry['versions'])}" if intact
                 else f"{binary_name(key)} or a file beside it no longer matches the verified download.",
                 "" if intact else "reinstall")]


def needs(key, data_root, *, tools=None):
    """Every requirement of one scanner, met or not. `data_root` is Mini Scanner's data folder."""
    from . import scans

    if key == "zero":
        found = [Need("Ordinary user session", not scans.elevated(),
                      "Zero Breach refuses to run as administrator. Open Mini Scanner without elevation.")]
        if tools is not None:
            try:
                _, release = tools.zero_engine()
                found.append(Need("Verified Zero Breach engine", True, f"Engine {release}"))
            except (OSError, ValueError) as exc:
                found.append(Need("Verified Zero Breach engine", False, str(exc)[:200]))
        try:
            free = shutil.disk_usage(data_root).free
            found.append(Need("3 GiB of free temporary space", free >= scans.ZERO_FREE_SPACE,
                              f"{free / GIB:.1f} GiB free on the drive that holds Mini Scanner's data."))
        except OSError:
            pass
        return found
    if key == "defender":
        if not scans.WINDOWS:
            return [Need("Windows", False, "Microsoft Defender scans run on Windows.")]
        return [Need("Microsoft Defender command-line scanner", scans.defender_exe() is not None,
                     "MpCmdRun.exe is part of Windows Security. Turn Microsoft Defender Antivirus on to restore it.")]
    if key == "posture":
        if scans.WINDOWS:
            return [Need("Windows PowerShell", scans.POWERSHELL.is_file(),
                         "Firewall and drive-encryption state are read through Windows PowerShell.")]
        if scans.MAC:
            return []
        firewall = any(Path(path).is_file() for path in ("/usr/sbin/ufw", "/usr/bin/firewall-cmd"))
        return [Need("ufw or firewalld", firewall, "Neither firewall manager is installed, so the firewall "
                     "state cannot be read.", blocks=False)]
    if key in {"miner", "startup", "network"}:
        return []
    if key == "clam":
        from .advanced import locate_clam

        binary = locate_clam(data_root)
        if binary is None:
            return [Need("ClamAV", False, "Install ClamAV from its publisher (Tools & updates → Add tool → ClamAV)."),
                    Need("ClamAV signature database", False, "Downloaded automatically once ClamAV is installed.")]
        database = clam_database(binary, data_root)
        updater = clam_updater(binary)
        return [Need("ClamAV", True, str(binary)),
                Need("ClamAV signature database", database is not None,
                     str(database) if database else
                     "No signatures yet. Mini Scanner downloads them with ClamAV's updater." if updater else
                     "No signatures, and freshclam is missing beside clamscan. Reinstall ClamAV.",
                     "" if database or not updater else "signatures",
                     # An installation may keep its signatures where Mini Scanner does not look.
                     blocks=False)]
    from .advanced import CURATED

    if key not in CURATED:
        return []
    if key == "lynis" and scans.WINDOWS:
        return [Need("macOS or Linux", False, "Lynis audits macOS and Linux.")]
    found = _managed(key, data_root)
    if key in {"osv", "hayabusa"}:
        from .project_scans import INPUT_LABELS, inputs, select_input

        chosen = inputs(data_root).get(key)
        detail, ready = "Choose one in Tools & updates → Scan inputs.", False
        if chosen:
            try:
                detail, ready = str(select_input(key, chosen)), True
            except (OSError, ValueError) as exc:
                detail = f"{chosen} can no longer be used · {exc}"
        found.append(Need(INPUT_LABELS[key], ready, detail))
    return found


def blocker(found):
    """What to tell the person when a scan cannot start, or None when it can."""
    unmet = [need for need in found if not need.met and need.blocks]
    if not unmet:
        return None
    first = unmet[0]
    supplied = {"reinstall": " Mini Scanner reinstalls it at the next update check.",
                "signatures": " Mini Scanner downloads it at the next update check."}.get(first.fix, "")
    return f"Needs: {first.name} · {first.detail}{supplied}"[:300]


def describe(found):
    if not found:
        return "Requirements: none beyond Mini Scanner itself."
    return "Requirements:\n" + "\n".join(
        f"  {'✓' if need.met else '✗'} {need.name} — {need.detail}"
        + ("  (installed automatically)" if need.fix and not need.met else "") for need in found)


def fetch_signatures(binary, data_root, stop, *, run):
    """Download ClamAV's signature database into Mini Scanner's folder with ClamAV's own updater,
    which verifies the publisher's signature on each database."""
    from .storage import scratch_dir

    updater = clam_updater(binary)
    if updater is None:
        raise ValueError("freshclam is missing beside clamscan.")
    target = data_root / "advanced/clamav-db"
    with scratch_dir("clam", data_root) as temp:
        work = Path(temp)
        staged = work / "database"
        staged.mkdir()
        config = work / "freshclam.conf"
        config.write_text("DatabaseMirror database.clamav.net\nScriptedUpdates no\nCheckFrequency 0\n"
                          "Foreground yes\n", encoding="utf-8")
        status, _ = run([str(updater), f"--config-file={config}", f"--datadir={staged}", "--no-warnings"],
                        stop, work=work, timeout=SIGNATURE_TIMEOUT, budget=SIGNATURE_BUDGET)
        if status != 0 or not any((staged / name).is_file() for name in SIGNATURES):
            raise ValueError("ClamAV's updater did not deliver a signature database.")
        target.parent.mkdir(mode=0o700, exist_ok=True)
        if target.is_symlink():
            raise ValueError("The signature folder is not a regular folder.")
        retired = work / "previous"
        if target.exists():
            target.rename(retired)
        staged.rename(target)
    return target


def supply(key, data_root, emit, stop, *, run):
    """Install what `key` lacks and Mini Scanner can provide. Returns the names it supplied."""
    from .tools import Update

    supplied = []
    for need in needs(key, data_root):
        if need.met or not need.fix or stop.is_set():
            continue
        if need.fix == "signatures":
            from .advanced import locate_clam

            emit(Update("clam", "ClamAV", "installing", "Downloading the signature database"))
            target = fetch_signatures(locate_clam(data_root), data_root, stop, run=run)
            emit(Update("clam", "ClamAV", "installed", f"Signature database installed · {target}", 100, 100))
        elif need.fix == "reinstall":
            from .advanced import AdvancedTools

            AdvancedTools(data_root).check(key, emit, stop, run=run, repair=True)
        supplied.append(need.name)
    return supplied
