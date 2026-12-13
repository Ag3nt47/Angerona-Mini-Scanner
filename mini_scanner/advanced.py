"""Curated YARA-X and Gitleaks release installs and local tool discovery."""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import sys
import tarfile
import tempfile
import zipfile

from .storage import read_json, sha256_file, write_json
from .tools import SHA256, Update, github_open, version

YARA_REPO = "VirusTotal/yara-x"
FORGE_REPO = "YARAHQ/yara-forge"
GITLEAKS_REPO = "gitleaks/gitleaks"
CLAM_REPO = "Cisco-Talos/clamav"
CURATED = {"yara": ("YARA-X", YARA_REPO), "gitleaks": ("Gitleaks", GITLEAKS_REPO)}
MAX_DOWNLOAD = 80 * 1024 * 1024
BINARY_NAMES = {"yara": "yr", "gitleaks": "gitleaks"}
MAX_EXTRACT = 128 * 1024 * 1024


@dataclass(frozen=True)
class Asset:
    tag: str
    name: str
    url: str
    size: int
    digest: str


def release_asset(repo, filename):
    with github_open(f"https://api.github.com/repos/{repo}/releases/latest") as response:
        data = response.read(1_048_577)
    if len(data) > 1_048_576:
        raise ValueError("GitHub release metadata exceeds its size limit.")
    release = json.loads(data)
    tag = release["tag_name"]
    if not re.fullmatch(r"[A-Za-z0-9._-]{1,70}", tag or ""):
        raise ValueError("GitHub returned an unsupported release tag.")
    name = filename(tag)
    item = next((item for item in release.get("assets", []) if item.get("name") == name), {})
    uri = f"https://github.com/{repo}/releases/download/{tag}/{name}"
    digest = item.get("digest") or ""
    size = item.get("size")
    if (type(size) is not int or not 0 < size <= MAX_DOWNLOAD or not digest.startswith("sha256:")
            or not SHA256.fullmatch(digest[7:]) or item.get("browser_download_url", "").casefold() != uri.casefold()):
        raise ValueError(f"No compatible GitHub asset with a published SHA-256 digest: {name}.")
    return Asset(tag, name, uri, size, digest[7:])


def curated_assets(key):
    arch = platform.machine().lower()
    arm = arch in {"arm64", "aarch64"}
    if not arm and arch not in {"amd64", "x86_64", "x64"}:
        raise ValueError("Curated releases require a 64-bit Intel or ARM machine.")
    ext = "zip" if sys.platform == "win32" else "tar.gz"
    if key == "yara":
        suffix = {"win32": "pc-windows-msvc", "darwin": "apple-darwin", "linux": "unknown-linux-gnu"}[sys.platform]
        cpu = "aarch64" if arm else "x86_64"
        engine = release_asset(YARA_REPO, lambda tag: f"yara-x-{tag}-{cpu}-{suffix}.{ext}")
        rules = release_asset(FORGE_REPO, lambda _tag: "yara-forge-rules-core.zip")
        return engine, rules
    suffix = {"win32": "windows", "darwin": "darwin", "linux": "linux"}[sys.platform]
    cpu = "arm64" if arm else "x64"
    return (release_asset(GITLEAKS_REPO, lambda tag: f"gitleaks_{tag.removeprefix('v')}_{suffix}_{cpu}.{ext}"),)


def fetch(asset, path, report, stop):
    downloaded = 0
    digest = hashlib.sha256()
    with github_open(asset.url) as response, path.open("xb") as stream:
        while chunk := response.read(128 * 1024):
            if stop.is_set():
                raise InterruptedError("Download cancelled.")
            downloaded += len(chunk)
            if downloaded > asset.size:
                raise ValueError("Downloaded file exceeds the GitHub asset size.")
            digest.update(chunk)
            stream.write(chunk)
            report(downloaded)
    if downloaded != asset.size or digest.hexdigest() != asset.digest:
        raise ValueError("GitHub asset size or digest did not match.")


def unpack_one(archive, expected, destination):
    def accepted(name):
        path = Path(name.replace("\\", "/"))
        return path.name == expected and not path.is_absolute() and ".." not in path.parts

    if zipfile.is_zipfile(archive):
        with zipfile.ZipFile(archive) as source:
            members = [member for member in source.infolist() if accepted(member.filename) and not member.is_dir()]
            if len(members) != 1 or not 0 < members[0].file_size <= MAX_EXTRACT:
                raise ValueError("Unexpected ZIP release layout.")
            with source.open(members[0]) as payload, destination.open("xb") as output:
                shutil.copyfileobj(payload, output, 128 * 1024)
    else:
        with tarfile.open(archive, "r:gz") as source:
            for member in source:
                if accepted(member.name) and member.isfile() and 0 < member.size <= MAX_EXTRACT:
                    with source.extractfile(member) as payload, destination.open("xb") as output:
                        shutil.copyfileobj(payload, output, 128 * 1024)
                    return
            raise ValueError("Expected file is absent from the GitHub archive.")


def binary_name(key):
    return BINARY_NAMES[key] + (".exe" if sys.platform == "win32" else "")


class AdvancedTools:
    def __init__(self, data_root):
        self.root = data_root / "advanced"
        self.root.mkdir(mode=0o700, exist_ok=True)

    def get(self, key):
        try:
            entry = read_json(self.root / f"{key}.json", 4096)
            identity = entry["id"]
            if not re.fullmatch(r"[a-f0-9]{24}", identity):
                return None
            namespace = self.root / f"{key}-{identity}"
            binary = namespace / binary_name(key)
            rules = namespace / "compiled.yarc"
            if namespace.is_symlink() or binary.is_symlink() or not binary.is_file():
                return None
            if key == "yara" and (rules.is_symlink() or not rules.is_file()):
                return None
            return {**entry, "binary": binary, "rules": rules}
        except (OSError, ValueError, KeyError, TypeError):
            return None

    def check(self, key, emit, stop, *, assets=None, run):
        if stop.is_set():
            return
        name, repo = CURATED[key]
        emit(Update(key, name, "checking", "Checking GitHub"))
        files = assets if assets else curated_assets(key)
        tag, release = files[0].tag, f"https://github.com/{repo}/releases/tag/{files[0].tag}"
        previous = self.get(key)
        stamps = [item.tag for item in files]
        if previous and previous["versions"] == stamps:
            emit(Update(key, name, "current", f"Up to date · {', '.join(stamps)}", link=release))
            return
        if previous and version(tag) and version(previous["versions"][0]) and version(tag) < version(previous["versions"][0]):
            raise ValueError("The advertised release is older than the installed engine.")
        emit(Update(key, name, "found", f"New Update Found · {', '.join(stamps)}", link=release))
        identity = hashlib.sha256("".join(item.digest for item in files).encode()).hexdigest()[:24]
        destination = self.root / f"{key}-{identity}"
        with tempfile.TemporaryDirectory(prefix=f".{key}-", dir=self.root) as temp:
            workspace = Path(temp)
            active = workspace / "active"
            active.mkdir()
            binary = active / binary_name(key)
            downloaded, total = 0, sum(item.size for item in files)
            previous_percent = -1

            def progress(count):
                nonlocal previous_percent
                percent = (downloaded + count) * 100 // total
                if previous_percent != percent:
                    previous_percent = percent
                    emit(Update(key, name, "downloading", f"Downloading {tag}", percent, link=release))

            for index, item in enumerate(files):
                archive = workspace / f"payload-{index}"
                fetch(item, archive, progress, stop)
                downloaded += item.size
                target = binary if index == 0 else active / "core.yar"
                unpack_one(archive, binary.name if index == 0 else "yara-rules-core.yar", target)
            binary.chmod(0o700)
            emit(Update(key, name, "installing", "Verifying engine", 100, 35, release))
            request = [str(binary), "--version"] if key == "yara" else [str(binary), "version"]
            status, console = run(request, stop, work=workspace, timeout=25)
            if status != 0 or tag.removeprefix("v") not in console:
                raise ValueError("The downloaded scanner failed its version check.")
            if key == "yara":
                status, _ = run([str(binary), "compile", "--disable-warnings", "--output",
                                 str(active / "compiled.yarc"), str(active / "core.yar")], stop,
                                work=workspace, timeout=120, budget=350 * 1024 * 1024)
                if status or not (active / "compiled.yarc").is_file():
                    raise ValueError("YARA Forge rules failed compilation against this YARA-X release.")
            emit(Update(key, name, "installing", "Activating verified scanner", 100, 85, release))
            if stop.is_set():
                raise InterruptedError("Installation cancelled.")
            if not destination.exists():
                os.rename(active, destination)
            write_json(self.root / f"{key}.json", {
                "id": identity, "versions": stamps,
                "binary_sha256": sha256_file(destination / binary.name, MAX_EXTRACT),
                "rules_sha256": sha256_file(destination / "compiled.yarc", MAX_EXTRACT) if key == "yara" else None,
            })
        emit(Update(key, name, "installed", f"Installed {', '.join(stamps)}", 100, 100, release))

    def remove(self, key):
        if key not in CURATED or not self.get(key):
            raise ValueError("Select an installed curated tool.")
        (self.root / f"{key}.json").unlink()


def locate_clam(data_root):
    name = "clamscan.exe" if sys.platform == "win32" else "clamscan"
    candidates = [data_root / "advanced/clamav/bin" / name, shutil.which(name)]
    if sys.platform == "darwin":
        candidates += [Path("/usr/local/clamav/bin/clamscan"), Path("/opt/homebrew/bin/clamscan")]
    elif sys.platform == "win32" and os.environ.get("ProgramFiles"):
        candidates.append(Path(os.environ["ProgramFiles"]) / "ClamAV/clamscan.exe")
    return next((Path(path) for path in candidates if path and Path(path).is_file()), None)
