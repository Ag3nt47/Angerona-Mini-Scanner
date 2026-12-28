"""Validated local file response and optional redacted Ollama guidance."""
from __future__ import annotations

from dataclasses import dataclass
import http.client
import json
import os
from pathlib import Path
import shutil
import stat
import sys
import tempfile
import uuid

from .storage import sha256_file, write_json

MAX_FILE = 96 * 1024 * 1024


@dataclass(frozen=True)
class FileIdentity:
    path: Path
    inode: int
    device: int
    size: int
    modified: int
    digest: str


def user_file_roots(home: Path):
    roots = [home / name for name in ("Downloads", "Desktop", "Library/LaunchAgents",
                                      ".config/autostart", ".config/systemd/user")]
    if sys.platform == "win32":
        roots.append(home / "AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup")
    return tuple(roots)


def user_file(path, *, limit=MAX_FILE):
    """Admit only concrete regular files in selected user-controlled locations."""
    path = Path(path)
    home = Path.home().resolve()
    roots = user_file_roots(home)
    try:
        if not path.is_absolute() or path.resolve(strict=True) != path:
            return None
        if not any(path.is_relative_to(root) for root in roots):
            return None
        info = path.stat(follow_symlinks=False)
        if (not stat.S_ISREG(info.st_mode) or info.st_size > min(limit, MAX_FILE) or info.st_nlink != 1
                or (os.name == "nt" and getattr(info, "st_file_attributes", 0) & 1024)
                or (hasattr(os, "getuid") and info.st_uid != os.getuid())):
            return None
        identity = FileIdentity(path, info.st_ino, info.st_dev, info.st_size, info.st_mtime_ns,
                                sha256_file(path, info.st_size))
        if matches_file(path, identity):
            return identity
    except (OSError, ValueError, RuntimeError):
        pass
    return None


def matches_file(path, identity):
    info = path.stat(follow_symlinks=False)
    return (stat.S_ISREG(info.st_mode) and info.st_nlink == 1
            and (info.st_ino, info.st_dev, info.st_size, info.st_mtime_ns) ==
                (identity.inode, identity.device, identity.size, identity.modified)
            and sha256_file(path, identity.size) == identity.digest)


def respond_file(identity, root, *, delete):
    source = identity.path
    if user_file(source) != identity:
        raise ValueError("The file changed since the scan. Run a fresh scan.")
    # Claim the exact directory entry on the original filesystem. A replacement
    # spotted after the rename is recovered without overwriting another file.
    hold = Path(tempfile.mkdtemp(prefix=".angerona-response-", dir=source.parent))
    claimed = hold / "item"
    vault = None
    try:
        if source.parent.resolve(strict=True) != source.parent:
            raise ValueError("The source directory changed.")
        os.rename(source, claimed)
        if not matches_file(claimed, identity):
            raise ValueError("The file changed while the response was starting.")
        if not delete:
            parent = root / "quarantine"
            parent.mkdir(mode=0o700, exist_ok=True)
            if parent.is_symlink():
                raise ValueError("The quarantine folder could not be verified.")
            vault = parent / uuid.uuid4().hex
            vault.mkdir(mode=0o700)
            with (vault / "item.quarantined").open("xb") as target, claimed.open("rb") as content:
                shutil.copyfileobj(content, target, length=256 * 1024)
                target.flush()
                os.fsync(target.fileno())
            if sha256_file(vault / "item.quarantined", identity.size) != identity.digest:
                raise ValueError("The quarantined copy failed verification.")
            write_json(vault / "receipt.json", {
                "original": str(source), "sha256": identity.digest, "size": identity.size,
            })
        claimed.unlink()
        return "Deleted" if delete else f"Isolated in quarantine · {vault.name}"
    except (OSError, ValueError) as exc:
        if claimed.exists() or claimed.is_symlink():
            try:
                os.link(claimed, source, follow_symlinks=False)
                claimed.unlink()
            except OSError:
                raise ValueError(f"File preserved at {claimed}. The original path could not be restored.") from exc
        if vault is not None:
            shutil.rmtree(vault, ignore_errors=True)
        raise
    finally:
        try:
            hold.rmdir()
        except OSError:
            pass


GUIDANCE = {
    "behavior": "Confirm whether mining was intentional. Check the application publisher. Quarantine a confirmed unwanted file, then recheck the process and its launch entries.",
    "botnet": "Check the application publisher and whether the connection was expected. Shared addresses can have unrelated users. Use an updated antivirus scan before removal.",
    "bandwidth": "Check whether you enrolled in bandwidth sharing. If unexpected, uninstall the client through the operating system and review its startup settings.",
    "scripts": "Verify the file with its owner or publisher without running it. Isolate a confirmed unwanted script, then recheck the original location.",
    "persistence": "Review the named launch item with your operating system’s startup tools. Confirm the publisher before changing an entry or removing its program.",
    "verification": "Run a fresh scan if a target returns. Review its startup source and confirm its identity before responding again.",
    "zero": "Install current OS and browser security updates through their built-in update screens. Compare the indicator with the cited upstream report and check which collectors were available.",
    "miner": "Review how the process starts. Update the OS and security software, then remove any unauthorized launch entry through the host’s startup settings. If the miner came from another app, update or remove that app using its official source.",
    "defender": "Open Windows Security to review Protection history and check for protection updates. Apply Windows Update security fixes for any affected component.",
    "posture": "Review the named control in the system’s security settings. Apply pending vendor security updates and enable the protection where appropriate.",
    "startup": "Review the named item in Startup Apps, Login Items, or your local service manager. Check its publisher and get a supported update from the publisher when available.",
    "yara": "Review the exact rule name and matched file. Check the rule source for affected products and versions, and get fixes from the software vendor.",
    "gitleaks": "Revoke and rotate the suspected credential with its issuer. Review application configuration and repository history for remaining copies after rotation.",
    "clam": "Review the signature and file origin, refresh your malware definitions, and obtain an updated copy of affected software through its publisher.",
    "network": "Identify the application that owns the listener. Update it through its publisher and verify its bind address or firewall rule against how you use it.",
}


def patch_guidance(scanner):
    return GUIDANCE.get(scanner, "Verify the matched indicator against the pack publisher’s release notes. Use the affected software vendor’s update channel if a product and version are confirmed.")


def _ollama(method, path, payload=None):
    connection = http.client.HTTPConnection("127.0.0.1", 11434, timeout=45 if payload else 4)
    try:
        connection.request(method, path, body=json.dumps(payload) if payload else None,
                           headers={"Content-Type": "application/json"})
        response = connection.getresponse()
        if response.status != 200:
            raise ValueError(f"Local Ollama returned HTTP {response.status}.")
        raw = response.read(262145)
        if len(raw) > 262144:
            raise ValueError("Local Ollama returned an oversized response.")
        return json.loads(raw)
    finally:
        connection.close()


def ask_local(scanner, finding_kind, platform):
    # Only app-defined categories are shared. Paths, PIDs, report content, and
    # GitHub pack labels stay in the review window.
    kind = scanner if scanner in GUIDANCE else "local indicator pack"
    models = _ollama("GET", "/api/tags").get("models", [])
    model = next((item["name"] for item in models if isinstance(item.get("name"), str)
                  and "cloud" not in item["name"].lower()), None)
    if model is None:
        raise ValueError("Start Ollama and install a local model to use Ask AI.")
    answer = _ollama("POST", "/api/chat", {
        "model": model, "stream": False, "options": {"num_predict": 400},
        "messages": [
            {"role": "system", "content": "Provide defensive security triage and vendor patch guidance. Explain uncertainty. Do not invent CVEs, provide exploit steps, or ask the user to run commands."},
            {"role": "user", "content": f"Platform: {platform}. Scanner: {kind}. Review category: {finding_kind}. What should the operator verify, and where should they look for relevant patches?"},
        ],
    })
    message = (answer.get("message") or {}).get("content")
    if not isinstance(message, str) or not message.strip():
        raise ValueError("The Ollama model returned no review guidance.")
    return message[:8000]
