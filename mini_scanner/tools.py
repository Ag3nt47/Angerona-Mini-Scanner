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
from urllib import error, request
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


def checked_pack(path, *, expected_sha256):
    """Validate and decode exactly the bytes covered by the recorded digest."""
    with path.open("rb") as stream:
        raw = stream.read(MAX_PACK + 1)
    if len(raw) > MAX_PACK:
        raise ValueError("The rule pack exceeds its size limit.")
    if hashlib.sha256(raw).hexdigest() != expected_sha256:
        raise ValueError("The rule pack no longer matches its recorded digest.")
    payload = json.loads(raw)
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


def github_document(url, limit):
    with github_open(url) as response:
        raw = response.read(limit + 1)
    if len(raw) > limit:
        raise ValueError("GitHub release metadata exceeds its size limit.")
    return raw


def latest_release(repo):
    repo = repo_name(repo)
    try:
        return json.loads(github_document(f"https://api.github.com/repos/{repo}/releases/latest", 1_048_576))
    except error.HTTPError as exc:
        if exc.code not in {403, 429}:
            raise
        exc.close()
    return public_release(repo)


def public_release(repo):
    repo = repo_name(repo)
    with github_open(f"https://github.com/{repo}/releases/latest") as response:
        location = urlsplit(response.geturl())
    prefix = f"/{repo}/releases/tag/"
    tag = location.path[len(prefix):]
    if (location.scheme != "https" or location.netloc != "github.com"
            or not location.path.casefold().startswith(prefix.casefold())
            or not valid_release_tag(tag)):
        raise ValueError("GitHub did not return a public stable release.")
    return {"tag_name": tag}


def valid_release_tag(tag):
    return bool(re.fullmatch(r"[A-Za-z0-9._-]{1,70}", tag or "") and tag not in {".", ".."})


def release_assets(repo, release):
    if "assets" in release:
        return release["assets"]
    repo, tag = repo_name(repo), release["tag_name"]
    if not valid_release_tag(tag):
        raise ValueError("GitHub returned an unsupported release tag.")
    href = re.compile(r'<a\s+href="(/' + re.escape(repo) + r'/releases/download/' + re.escape(tag)
                      + r'/([A-Za-z0-9_.+-]{1,200}))"', re.IGNORECASE)
    digest = re.compile(r'<clipboard-copy\b[^>]{0,600}\bvalue="(sha256:[0-9a-f]{64})"')
    page = github_document(f"https://github.com/{repo}/releases/expanded_assets/{tag}", 2_097_152).decode("utf-8")
    rows = []
    for line in page.split("</li>"):
        link = href.search(line)
        checksum = digest.search(line)
        if link:
            rows.append({"name": link[2], "browser_download_url": "https://github.com" + link[1],
                         "digest": checksum[1] if checksum else None, "size": None})
    return rows


def download_size(response, published, limit):
    header = response.headers.get("Content-Length", "")
    size = published if published is not None else int(header) if re.fullmatch(r"[0-9]{1,12}", header) else None
    if size is not None and not 0 < size <= limit:
        raise ValueError("Download exceeds its size limit.")
    return size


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
        release = latest_release(repo)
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
        asset = next((row for row in release_assets(repo, release) if row.get("name") == asset_name), {})
        digest = asset.get("digest") or ""
        size = asset.get("size")
        download_url = f"https://github.com/{repo}/releases/download/{new_tag}/{asset_name}"
        if (not digest.startswith("sha256:") or not SHA256.fullmatch(digest[7:])
                or asset.get("browser_download_url", "").casefold() != download_url.casefold()
                or size is not None and (type(size) is not int or not 0 < size <= size_limit)):
            raise ValueError(f"The release needs a bounded, SHA-256 verified {asset_name} asset.")
        if preview is not None and (digest[7:] != preview.digest
                                    or size is not None and preview.size is not None and size != preview.size):
            raise ValueError("The release asset changed after the check.")
        fd, temporary = tempfile.mkstemp(prefix=".download-", dir=self.root)
        path = Path(temporary)
        try:
            checksum = hashlib.sha256()
            count = 0
            with os.fdopen(fd, "wb") as stream, github_open(download_url) as response:
                size = download_size(response, size, size_limit)
                emit(Update(key, name, "downloading", f"Downloading {new_tag}", 0 if size else None, link=link))
                while chunk := response.read(64 * 1024):
                    if stop is not None and stop.is_set():
                        raise InterruptedError("Update cancelled.")
                    count += len(chunk)
                    if count > (size or size_limit):
                        raise ValueError("The downloaded asset is larger than the published size.")
                    checksum.update(chunk)
                    stream.write(chunk)
                    if size:
                        emit(Update(key, name, "downloading", f"Downloading {new_tag}", count * 100 // size, link=link))
            if (size is not None and count != size) or checksum.hexdigest() != digest[7:]:
                raise ValueError("GitHub asset size or digest did not match.")
            emit(Update(key, name, "installing", "Validating downloaded release", 100, 30, link))
            if is_zero:
                probe_zero(path, ".".join(map(str, version(new_tag))))
            else:
                name = checked_pack(path, expected_sha256=digest[7:])["name"]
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
