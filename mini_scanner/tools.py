"""GitHub update and installation for the bundled engine and local rule packs."""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import tempfile
from urllib import request
from urllib.parse import urlsplit

from . import VERSION
from .storage import ASSETS, read_json, sha256_file, write_json

ZERO_REPO = "interplains/Zero-Breach-Toolkit"
APP_REPO = "Ag3nt47/Angerona-Mini-Scanner"
ZERO_ASSET = "zero-breach-toolkit.py"
PACK_ASSET = "angerona-scan-pack.json"
ZERO = read_json(ASSETS / "zero_breach/catalog.json")
MAX_PACK = 256 * 1024
MAX_ENGINE = 16 * 1024 * 1024
SHA256 = re.compile(r"[0-9a-f]{64}")
REPO = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9_.-]{1,100}")
VERSION_TAG = re.compile(r"v?(\d{1,6})\.(\d{1,6})\.(\d{1,6})")


def version(tag):
    match = VERSION_TAG.fullmatch(tag or "") if isinstance(tag, str) else None
    return tuple(map(int, match.groups())) if match else None


def repo_name(value: str) -> str:
    value = value.strip()
    if value.startswith("https://github.com/"):
        value = value.removeprefix("https://github.com/").rstrip("/")
    if not REPO.fullmatch(value) or value.split("/")[1] in {".", ".."}:
        raise ValueError("Enter a GitHub owner/repository or its repository URL.")
    return value


def pack_id(repo):
    return "pack-" + hashlib.sha256(repo.lower().encode()).hexdigest()[:16]


def checked_pack(path):
    payload = read_json(path, MAX_PACK)
    if (type(payload) is not dict or set(payload) != {"schema", "name", "rules"}
            or type(payload.get("schema")) is not int or payload["schema"] != 1
            or not isinstance(payload.get("name"), str) or not 1 <= len(payload["name"]) <= 60
            or not isinstance(payload.get("rules"), list) or not 1 <= len(payload["rules"]) <= 250):
        raise ValueError("The release asset does not match the Mini Scanner rule pack format.")
    for rule in payload["rules"]:
        if type(rule) is not dict or set(rule) != {"type", "value", "title"}:
            raise ValueError("Invalid rule record.")
        kind, value, title = rule["type"], rule["value"], rule["title"]
        if not isinstance(title, str) or not 1 <= len(title) <= 120 or not isinstance(value, str):
            raise ValueError("Invalid rule title or value.")
        if kind == "process_name" and re.fullmatch(r"[\w .+_-]{1,80}", value, re.ASCII):
            continue
        if kind == "listen_port" and value.isascii() and value.isdecimal() and len(value) <= 5 and 0 < int(value) <= 65535:
            continue
        if kind == "process_sha256" and SHA256.fullmatch(value):
            continue
        raise ValueError("Unsupported or invalid local rule.")
    return payload


class GitHubRedirect(request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        parsed = urlsplit(newurl)
        if (parsed.scheme != "https" or parsed.netloc not in
                {"github.com", "api.github.com", "release-assets.githubusercontent.com", "objects.githubusercontent.com"}):
            raise ValueError("GitHub redirected to an unexpected host.")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def github_open(url):
    return request.build_opener(GitHubRedirect()).open(request.Request(url, headers={
        "User-Agent": "Angerona-Mini-Scanner/" + VERSION,
    }), timeout=10)


@dataclass(frozen=True)
class Update:
    key: str
    name: str
    state: str
    message: str
    download: int | None = None
    install: int | None = None
    link: str = ""


class Tools:
    def __init__(self, root):
        self.root = root / "tools"
        self.root.mkdir(mode=0o700, exist_ok=True)

    def installed(self):
        records = {}
        for file in list(self.root.glob("*.json"))[:64]:
            try:
                if file.is_symlink():
                    continue
                item = read_json(file, 8192)
                repo = repo_name(item["repo"])
                normalized = version(item["tag"])
                key = file.stem
                expected = pack_id(repo)
                if key == "zero" and repo == ZERO_REPO:
                    expected = "zero"
                if (key != expected or normalized is None or not SHA256.fullmatch(item["sha256"])
                        or not isinstance(item["name"], str) or not 1 <= len(item["name"]) <= 60):
                    continue
                artifact = self.root / f"{key}-{item['sha256']}.{'py' if key == 'zero' else 'pack'}"
                if not artifact.is_symlink() and artifact.is_file():
                    item["path"] = artifact
                    records[key] = item
            except (OSError, KeyError, ValueError, TypeError):
                continue
        return records

    def zero_engine(self):
        item = self.installed().get("zero")
        if item and sha256_file(item["path"], MAX_ENGINE) == item["sha256"]:
            return item["path"], ".".join(map(str, version(item["tag"])))
        path = ASSETS / "zero_breach/engine.py"
        if sha256_file(path, MAX_ENGINE) != ZERO["artifact"]["sha256"]:
            raise ValueError("Bundled Zero Breach engine failed its integrity check.")
        return path, ZERO["version"]

    def packs(self):
        for key, item in self.installed().items():
            if key != "zero":
                yield key, item

    def check(self, repo, emit, *, add=False, probe_zero=None, stop=None, preview=None):
        repo = repo_name(repo)
        is_zero = repo.casefold() == ZERO_REPO.casefold()
        if is_zero:
            repo = ZERO_REPO
            if probe_zero is None:
                raise ValueError("Zero Breach requires an engine compatibility check.")
        key = "zero" if is_zero else pack_id(repo)
        record = self.installed().get(key)
        if add and not record and not is_zero and sum(1 for _ in self.packs()) >= 24:
            raise ValueError("Remove a scanner pack before adding another.")
        name = "Zero Breach" if is_zero else record["name"] if record else repo
        tag = record["tag"] if record else ZERO["version"] if is_zero else None
        emit(Update(key, name, "checking", "Checking GitHub"))
        with github_open(f"https://api.github.com/repos/{repo}/releases/latest") as response:
            raw = response.read(1_048_577)
        if len(raw) > 1_048_576:
            raise ValueError("GitHub release metadata exceeds its size limit.")
        release = json.loads(raw)
        new_tag = release["tag_name"]
        if version(new_tag) is None:
            raise ValueError("The latest stable release needs a numeric version tag.")
        if preview is not None and new_tag != preview.tag:
            raise ValueError("The release changed after the check. Check it again before installing.")
        if tag and version(new_tag) <= version(tag):
            emit(Update(key, name, "current", f"Up to date · {tag}"))
            return
        link = f"https://github.com/{repo}/releases/tag/{new_tag}"
        emit(Update(key, name, "found", f"New Update Found · {new_tag}", link=link))
        asset_name, size_limit = (ZERO_ASSET, MAX_ENGINE) if is_zero else (PACK_ASSET, MAX_PACK)
        asset = next((row for row in release.get("assets", []) if row.get("name") == asset_name), {})
        digest = asset.get("digest") or ""
        size = asset.get("size")
        download_url = f"https://github.com/{repo}/releases/download/{new_tag}/{asset_name}"
        if (not digest.startswith("sha256:") or not SHA256.fullmatch(digest[7:])
                or asset.get("browser_download_url", "").casefold() != download_url.casefold()
                or type(size) is not int or not 0 < size <= size_limit):
            raise ValueError(f"The release needs a bounded, SHA-256 verified {asset_name} asset.")
        if preview is not None and (size != preview.size or digest[7:] != preview.digest):
            raise ValueError("The release asset changed after the check.")
        fd, temporary = tempfile.mkstemp(prefix=".download-", dir=self.root)
        path = Path(temporary)
        try:
            checksum = hashlib.sha256()
            count = 0
            with os.fdopen(fd, "wb") as stream, github_open(download_url) as response:
                while chunk := response.read(64 * 1024):
                    if stop is not None and stop.is_set():
                        raise InterruptedError("Update cancelled.")
                    count += len(chunk)
                    if count > size:
                        raise ValueError("The downloaded asset is larger than the published size.")
                    checksum.update(chunk)
                    stream.write(chunk)
                    emit(Update(key, name, "downloading", f"Downloading {new_tag}", count * 100 // size, link=link))
            if count != size or checksum.hexdigest() != digest[7:]:
                raise ValueError("GitHub asset size or digest did not match.")
            emit(Update(key, name, "installing", "Validating downloaded release", 100, 30, link))
            if is_zero:
                probe_zero(path, ".".join(map(str, version(new_tag))))
            else:
                name = checked_pack(path)["name"]
            if stop is not None and stop.is_set():
                raise InterruptedError("Update cancelled.")
            emit(Update(key, name, "installing", "Activating verified release", 100, 80, link))
            target = self.root / f"{key}-{digest[7:]}.{'py' if is_zero else 'pack'}"
            os.replace(path, target)
            write_json(self.root / f"{key}.json", {
                "repo": repo, "tag": new_tag, "sha256": digest[7:], "name": name,
            })
            emit(Update(key, name, "installed", f"Installed {new_tag}", 100, 100, link))
        finally:
            path.unlink(missing_ok=True)

    def remove(self, key):
        if key not in self.installed() or key == "zero":
            raise ValueError("Select an installed GitHub scanner pack.")
        # Retain immutable artifacts for scans that already captured this version.
        (self.root / f"{key}.json").unlink()


def check_app(emit):
    with github_open(f"https://api.github.com/repos/{APP_REPO}/releases?per_page=30") as response:
        raw = response.read(2_097_153)
    if len(raw) > 2_097_152:
        raise ValueError("Companion release metadata exceeds its size limit.")
    prefix = "mini-scanner-"
    tags = [release["tag_name"] for release in json.loads(raw)
            if not release.get("draft") and not release.get("prerelease")
            and release.get("tag_name", "").startswith(prefix)
            and version(release["tag_name"][len(prefix):])]
    newest = max(tags, key=lambda tag: version(tag[len(prefix):]), default=None)
    if newest and version(newest[len(prefix):]) > version(VERSION):
        emit(Update("app", "Mini Scanner", "found", f"New Update Found · {newest[len(prefix):]}",
                    link=f"https://github.com/{APP_REPO}/releases/tag/{newest}"))
    else:
        emit(Update("app", "Mini Scanner", "current", f"Bundled scanners · {VERSION}"))
