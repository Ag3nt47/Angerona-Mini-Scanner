"""Extract verified publisher archives without letting entries escape staging."""
from pathlib import Path, PurePosixPath, PureWindowsPath
import hashlib
import json
import os
import shutil
import stat
import tarfile
import zipfile

from .storage import sha256_file


def unpack(archive, root, *, symlinks=False, limit=768 * 1024**2):
    try:
        _unpack(archive, root, symlinks, limit)
    except (tarfile.TarError, zipfile.BadZipFile, EOFError, RuntimeError, UnicodeError) as exc:
        raise ValueError("Release archive is invalid or truncated.") from exc


def _unpack(archive, root, symlinks, limit):
    paths = set()
    total = 0
    links = []
    hardlinks = []

    def safe_path(name):
        path = PurePosixPath(name)
        if (not path.parts or path.is_absolute() or PureWindowsPath(name).drive or "\\" in name
                or any(part in {".", ".."} or ":" in part or part.endswith((".", " "))
                       or PureWindowsPath(part).is_reserved() for part in path.parts)):
            raise ValueError("Unsafe archive entry.")
        return path

    def admit(name, size):
        nonlocal total
        path = safe_path(name.removeprefix("./").rstrip("/"))
        key = path.as_posix().casefold()
        total += size
        if key in paths or len(paths) >= 25000 or total > limit:
            raise ValueError("Archive contains duplicate entries or exceeds its limits.")
        paths.add(key)
        return root.joinpath(*path.parts)

    def put(target, mode, size, source):
        target.parent.mkdir(parents=True, exist_ok=True)
        with source, target.open("xb") as dest:
            shutil.copyfileobj(source, dest, 128 * 1024)
        if target.stat().st_size != size:
            raise ValueError("Archive member size changed during extraction.")
        target.chmod(0o700 if mode & 0o111 else 0o600)

    if zipfile.is_zipfile(archive):
        with zipfile.ZipFile(archive) as source:
            for item in source.infolist():
                if item.filename.startswith("__MACOSX/"):
                    continue
                target = admit(item.filename, item.file_size)
                mode = item.external_attr >> 16
                if item.is_dir():
                    target.mkdir(parents=True, exist_ok=True)
                elif stat.S_ISLNK(mode):
                    if not symlinks or item.file_size > 1024:
                        raise ValueError("Archive contains an unsupported symbolic link.")
                    links.append((target, source.read(item).decode("utf-8")))
                elif stat.S_IFMT(mode) in {0, stat.S_IFREG}:
                    put(target, mode, item.file_size, source.open(item))
                else:
                    raise ValueError("Archive contains an unsupported entry.")
    else:
        with tarfile.open(archive, "r:gz") as source:
            for item in source:
                if item.name in {".", "./"} and item.isdir():
                    continue
                target = admit(item.name, item.size)
                if item.isdir():
                    target.mkdir(parents=True, exist_ok=True)
                elif item.isfile():
                    put(target, item.mode, item.size, source.extractfile(item))
                elif item.issym() and symlinks:
                    links.append((target, item.linkname))
                elif item.islnk() and symlinks:
                    source_path = safe_path(item.linkname.removeprefix("./"))
                    hardlinks.append((target, root.joinpath(*source_path.parts)))
                else:
                    raise ValueError("Archive contains an unsupported entry.")
    for target, source in hardlinks:
        if not source.is_file():
            raise ValueError("Archive hard link does not reference an extracted file.")
        target.parent.mkdir(parents=True, exist_ok=True)
        os.link(source, target)
    base = root.resolve()
    for target, link in links:
        if not link or os.path.isabs(link) or "\\" in link or PureWindowsPath(link).drive:
            raise ValueError("Archive link has an invalid destination.")
        if not (target.parent / link).resolve().is_relative_to(base):
            raise ValueError("Archive link escapes its staging directory.")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.symlink_to(link)
    # A later link can affect how earlier destinations resolve.
    for target, _ in links:
        if not target.resolve().is_relative_to(base):
            raise ValueError("Archive link escapes its staging directory.")


def tree_digest(path):
    root = path.resolve()
    digest = hashlib.sha256()
    members = sorted(path.rglob("*")) if path.is_dir() else [path]
    if len(members) > 25000:
        raise ValueError("Staged app exceeds its file count limit.")
    for item in members:
        label = item.relative_to(path).as_posix() if item != path else "."
        if item.is_symlink():
            if not item.resolve().is_relative_to(root):
                raise ValueError("Staged application contains an escaping link.")
            desc = ("link", os.readlink(item))
        elif item.is_file():
            desc = ("file", sha256_file(item, 160 * 1024**2), bool(os.access(item, os.X_OK)))
        elif item.is_dir():
            desc = ("directory",)
        else:
            raise ValueError("Staged application contains an unsupported file.")
        digest.update(json.dumps([label, *desc], ensure_ascii=True).encode() + b"\n")
    return digest.hexdigest()
