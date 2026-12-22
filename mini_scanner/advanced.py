"""Curated release installs and local tool discovery."""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import os
from pathlib import Path
import platform
import re
import shutil
import sys
import tarfile
import tempfile
import zipfile
from urllib import request
from urllib.parse import urlsplit

from .archives import tree_digest, unpack

from .storage import read_json, sha256_file, write_json
from .tools import (SHA256, Update, download_size, github_open, latest_release, release_assets,
                    valid_release_tag, version)

YARA_REPO = "VirusTotal/yara-x"
FORGE_REPO = "YARAHQ/yara-forge"
GITLEAKS_REPO = "gitleaks/gitleaks"
CLAM_REPO = "Cisco-Talos/clamav"
CURATED = {
    "yara": ("YARA-X", YARA_REPO), "gitleaks": ("Gitleaks", GITLEAKS_REPO),
    "osv": ("OSV-Scanner", "google/osv-scanner"), "osquery": ("osquery", "osquery/osquery"),
    "hayabusa": ("Hayabusa", "Yamato-Security/hayabusa"), "lynis": ("Lynis", "CISOfy/lynis"),
}
TOOL_DETAILS = {
    "yara": "Matches local files against published YARA Forge signatures.",
    "gitleaks": "Looks for credential indicators in local Downloads and Desktop.",
    "osv": "Checks selected dependency lockfiles against public OSV advisories.",
    "osquery": "Inventories local processes, operating system and listening ports with fixed read-only queries.",
    "hayabusa": "Builds a detection timeline from a selected exported Windows EVTX file.",
    "lynis": "Audits local macOS or Linux hardening and records advisory recommendations.",
}
MAX_DOWNLOAD = 160 * 1024 * 1024
BINARY_NAMES = {"yara": "yr", "gitleaks": "gitleaks", "osv": "osv-scanner",
                "osquery": "osqueryi", "hayabusa": "hayabusa", "lynis": "lynis"}
MAX_EXTRACT = 128 * 1024 * 1024


def binary_limit(key):
    # The Linux osquery archive contains a substantially larger native binary.
    return 350 * 1024**2 if key == "osquery" else MAX_EXTRACT


@dataclass(frozen=True)
class Asset:
    tag: str
    name: str
    url: str
    size: int | None
    digest: str


def release_asset(repo, filename, *, release=None):
    release = latest_release(repo) if release is None else release
    tag = release["tag_name"]
    if not valid_release_tag(tag):
        raise ValueError("GitHub returned an unsupported release tag.")
    name = filename(tag)
    item = next((item for item in release_assets(repo, release) if item.get("name") == name), {})
    uri = f"https://github.com/{repo}/releases/download/{tag}/{name}"
    digest = item.get("digest") or ""
    size = item.get("size")
    if ((size is not None and (type(size) is not int or not 0 < size <= MAX_DOWNLOAD)) or not digest.startswith("sha256:")
            or not SHA256.fullmatch(digest[7:]) or item.get("browser_download_url", "").casefold() != uri.casefold()):
        raise ValueError(f"No compatible GitHub asset with a published SHA-256 digest: {name}.")
    return Asset(tag, name, uri, size, digest[7:])


def curated_assets(key):
    arch = platform.machine().lower()
    arm = arch in {"arm64", "aarch64"}
    if not arm and arch not in {"amd64", "x86_64", "x64"}:
        raise ValueError("Curated releases require a 64-bit Intel or ARM machine.")
    ext = "zip" if sys.platform == "win32" else "tar.gz"
    if key == "lynis":
        if sys.platform == "win32":
            raise ValueError("Lynis runs on macOS and Linux.")
        return (lynis_asset(latest_release(CURATED[key][1])["tag_name"]),)
    if key == "osv":
        suffix = "windows" if sys.platform == "win32" else sys.platform
        return (release_asset(CURATED[key][1], lambda _tag: f"osv-scanner_{suffix}_{'arm64' if arm else 'amd64'}"
                              + (".exe" if sys.platform == "win32" else "")),)
    if key == "osquery":
        if sys.platform == "darwin":
            return (release_asset(CURATED[key][1], lambda tag: f"osqueryd-macos-bare-{tag}.tar.gz"),)
        suffix = ("windows_arm64.zip" if arm else "windows_x86_64.zip") if sys.platform == "win32" else (
            "linux_aarch64.tar.gz" if arm else "linux_x86_64.tar.gz")
        return (release_asset(CURATED[key][1], lambda tag: f"osquery-{tag}{'_1' if sys.platform == 'linux' else ''}.{suffix}"),)
    if key == "hayabusa":
        suffix = {"win32": "win", "darwin": "mac", "linux": "lin"}[sys.platform]
        cpu = ("aarch64" if arm else "x64")
        return (release_asset(CURATED[key][1], lambda tag: f"hayabusa-{tag.removeprefix('v')}-{suffix}-{cpu}"
                              + ("-musl" if sys.platform == "linux" else "") + ".zip"),)
    if key == "yara":
        suffix = {"win32": "pc-windows-msvc", "darwin": "apple-darwin", "linux": "unknown-linux-gnu"}[sys.platform]
        cpu = "aarch64" if arm else "x86_64"
        engine = release_asset(YARA_REPO, lambda tag: f"yara-x-{tag}-{cpu}-{suffix}.{ext}")
        rules = release_asset(FORGE_REPO, lambda _tag: "yara-forge-rules-core.zip")
        return engine, rules
    suffix = {"win32": "windows", "darwin": "darwin", "linux": "linux"}[sys.platform]
    cpu = "arm64" if arm else "x64"
    return (release_asset(GITLEAKS_REPO, lambda tag: f"gitleaks_{tag.removeprefix('v')}_{suffix}_{cpu}.{ext}"),)


class _CISOfyRedirect(request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        parsed = urlsplit(newurl)
        if parsed.scheme != "https" or parsed.netloc not in {"cisofy.com", "downloads.cisofy.com"}:
            raise ValueError("Unexpected CISOfy download host.")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _cisofy_open(url):
    return request.build_opener(_CISOfyRedirect()).open(url, timeout=15)


def lynis_asset(tag):
    if not version(tag):
        raise ValueError("Invalid Lynis release version.")
    name = f"lynis-{tag}.tar.gz"
    url = f"https://downloads.cisofy.com/lynis/{name}"
    with _cisofy_open("https://cisofy.com/downloads/lynis/") as response:
        page = response.read(262145).decode("utf-8")
    match = re.search(r"Version:\s*" + re.escape(tag) + r"</li>\s*<li>SHA256 hash:\s*([a-f0-9]{64})</li>", page)
    if len(page) > 262144 or not match or f'href="{url}"' not in page:
        raise ValueError("CISOfy has not published a matching checksum for this GitHub release.")
    return Asset(tag, name, url, None, match[1])


def fetch(asset, path, report, stop):
    downloaded = 0
    digest = hashlib.sha256()
    opener = _cisofy_open if urlsplit(asset.url).netloc == "downloads.cisofy.com" else github_open
    with opener(asset.url) as response, path.open("xb") as stream:
        size = download_size(response, asset.size, MAX_DOWNLOAD)
        report(0, size)
        while chunk := response.read(128 * 1024):
            if stop.is_set():
                raise InterruptedError("Download cancelled.")
            downloaded += len(chunk)
            if downloaded > (size or MAX_DOWNLOAD):
                raise ValueError("Downloaded file exceeds the GitHub asset size.")
            digest.update(chunk)
            stream.write(chunk)
            report(downloaded, size)
    if (size is not None and downloaded != size) or digest.hexdigest() != asset.digest:
        raise ValueError("GitHub asset size or digest did not match.")


def unpack_one(archive, expected, destination, *, limit=MAX_EXTRACT):
    def accepted(name):
        path = Path(name.replace("\\", "/"))
        return path.name == expected and not path.is_absolute() and ".." not in path.parts

    if zipfile.is_zipfile(archive):
        with zipfile.ZipFile(archive) as source:
            members = [member for member in source.infolist() if accepted(member.filename) and not member.is_dir()]
            if len(members) != 1 or not 0 < members[0].file_size <= limit:
                raise ValueError("Unexpected ZIP release layout.")
            with source.open(members[0]) as payload, destination.open("xb") as output:
                shutil.copyfileobj(payload, output, 128 * 1024)
    else:
        with tarfile.open(archive, "r:gz") as source:
            for member in source:
                if accepted(member.name) and member.isfile() and 0 < member.size <= limit:
                    with source.extractfile(member) as payload, destination.open("xb") as output:
                        shutil.copyfileobj(payload, output, 128 * 1024)
                    return
            raise ValueError("Expected file is absent from the GitHub archive.")


def binary_name(key):
    return BINARY_NAMES[key] + (".exe" if sys.platform == "win32" and key != "lynis" else "")


def identity_for(files):
    return hashlib.sha256("".join(item.digest for item in files).encode()).hexdigest()[:24]


def install_tree(key, archive, active, binary, tag):
    unpack(archive, active, symlinks=key == "lynis", limit=320 * 1024**2)
    if key == "lynis":
        contents = active / "lynis"
        if not contents.is_dir() or not (contents / "lynis").is_file():
            raise ValueError("Unexpected Lynis release layout.")
        parked = active / "contents"
        contents.rename(parked)
        for child in parked.iterdir():
            child.rename(active / child.name)
        parked.rmdir()
        return
    candidates = [path for path in active.rglob("hayabusa*") if path.is_file()
                  and re.fullmatch(r"hayabusa(?:-" + re.escape(tag.removeprefix("v")) +
                                   r"-(?:mac|win|lin)-[a-z0-9_-]+)?(?:\.exe)?", path.name)]
    if len(candidates) != 1:
        raise ValueError("Unexpected Hayabusa release layout.")
    executable = candidates[0]
    if executable.parent != active:
        parent = executable.parent
        for child in parent.iterdir():
            child.rename(active / child.name)
        executable = active / executable.name
    if executable != binary:
        executable.rename(binary)
    if not (active / "rules").is_dir() or not (active / "config").is_dir():
        raise ValueError("Hayabusa rules or configuration are missing.")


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

    def check(self, key, emit, stop, *, assets=None, run, repair=False):
        """Install or update a curated scanner. `repair` replaces an installed copy whose files
        are missing or no longer match their verified download."""
        if stop.is_set():
            return
        name, repo = CURATED[key]
        emit(Update(key, name, "checking", "Checking GitHub"))
        files = assets if assets else curated_assets(key)
        tag, release = files[0].tag, f"https://github.com/{repo}/releases/tag/{files[0].tag}"
        previous = self.get(key)
        stamps = [item.tag for item in files]
        if previous and previous["versions"] == stamps and not repair:
            if previous.get("asset_id") not in {None, identity_for(files)}:
                raise ValueError("This publisher changed an already-installed release asset.")
            emit(Update(key, name, "current", f"Up to date · {', '.join(stamps)}", link=release))
            return
        if previous and version(tag) and version(previous["versions"][0]) and version(tag) < version(previous["versions"][0]):
            raise ValueError("The advertised release is older than the installed engine.")
        emit(Update(key, name, "found", f"New Update Found · {', '.join(stamps)}", link=release))
        identity = identity_for(files)
        destination = self.root / f"{key}-{identity}"
        limit = binary_limit(key)
        with tempfile.TemporaryDirectory(prefix=f".{key}-", dir=self.root) as temp:
            workspace = Path(temp)
            active = workspace / "active"
            active.mkdir()
            binary = active / binary_name(key)
            known_total = sum(item.size for item in files) if all(item.size for item in files) else None
            downloaded = 0
            previous_percent = -1

            def progress(count, size):
                nonlocal previous_percent
                total = known_total or (size if len(files) == 1 else None)
                percent = (downloaded + count) * 100 // total if total else None
                if previous_percent != percent:
                    previous_percent = percent
                    emit(Update(key, name, "downloading", f"Downloading {tag}", percent, link=release))

            for index, item in enumerate(files):
                archive = workspace / f"payload-{index}"
                fetch(item, archive, progress, stop)
                downloaded += archive.stat().st_size
                if key == "osv":
                    archive.rename(binary)
                elif key == "osquery":
                    upstream = "osqueryd" if sys.platform != "win32" else binary.name
                    unpack_one(archive, upstream, binary, limit=limit)
                elif key in {"hayabusa", "lynis"}:
                    install_tree(key, archive, active, binary, tag)
                else:
                    target = binary if index == 0 else active / "core.yar"
                    unpack_one(archive, binary.name if index == 0 else "yara-rules-core.yar", target)
            binary.chmod(0o700)
            emit(Update(key, name, "installing", "Verifying engine", 100, 35, release))
            probe = {"gitleaks": ["version"], "lynis": ["--version", "--usecwd"], "hayabusa": ["help"]}
            argv = [str(binary), *probe.get(key, ["--version"])]
            status, console = run(argv, stop, work=active, timeout=65)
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
            fingerprint = tree_digest(active) if key in {"lynis", "hayabusa"} else None
            if repair and destination.is_dir() and not destination.is_symlink():
                # The damaged copy leaves with the temporary workspace.
                os.rename(destination, workspace / "damaged")
            if destination.exists():
                if (sha256_file(destination / binary.name, limit) != sha256_file(binary, limit)
                        or fingerprint and tree_digest(destination) != fingerprint):
                    raise ValueError("Existing tool files differ from the verified download.")
            else:
                os.rename(active, destination)
            write_json(self.root / f"{key}.json", {
                "id": identity, "asset_id": identity, "versions": stamps, "tree": fingerprint,
                "binary_sha256": sha256_file(destination / binary.name, limit),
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
