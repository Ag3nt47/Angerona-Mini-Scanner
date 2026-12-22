"""Package a standalone desktop app on the current operating system."""
from __future__ import annotations

import argparse
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import zipfile

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from mini_scanner.engine_imports import needed  # noqa: E402 - needs the repository on the path
PRODUCT = "Angerona Mini Scanner"
WINDOWS = sys.platform == "win32"
MAC = sys.platform == "darwin"
BINARY = PRODUCT if MAC else "AngeronaMiniScanner"
def engine_imports():
    # PyInstaller cannot analyze the separately supervised Zero Breach source asset.
    engine = ROOT / "mini_scanner/assets/zero_breach/engine.py"
    return needed(engine.read_text(encoding="utf-8"))


def build(*, windows_exe=False):
    os.chdir(ROOT)
    icon = "mini-scanner.icns" if MAC else "mini-scanner.ico"
    flags = [
        "--noconfirm", "--clean", "--onefile" if windows_exe else "--onedir", "--windowed",
        "--name", "Angerona-Mini-Scanner-windows-x64" if windows_exe else BINARY,
        "--add-data", "LICENSE:licenses", "--add-data", "THIRD_PARTY_NOTICES.md:licenses",
        "--add-data", "mini_scanner/themeui/LICENSE:licenses/Angerona-ThemeUI",
    ]
    for asset in sorted((ROOT / "mini_scanner/assets").rglob("*")):
        if asset.is_file() and not {"__pycache__", ".DS_Store", ".gitattributes"}.intersection(asset.parts):
            flags += ["--add-data", f"{asset.relative_to(ROOT)}:{asset.parent.relative_to(ROOT)}"]
    if WINDOWS or MAC:
        flags += ["--icon", str(ROOT / "mini_scanner/assets" / icon)]
    if MAC:
        flags += ["--osx-bundle-identifier", "com.angerona.miniscanner"]
    for module in engine_imports():
        flags += ["--hidden-import", module]
    flags += ["--exclude-module", "mini_scanner.assets.zero_breach.engine"]
    subprocess.run([sys.executable, "-m", "PyInstaller", *flags, "launcher.py"], check=True)


def archive(target: str):
    dist = ROOT / "dist"
    if MAC:
        path = dist / f"{PRODUCT}.app"
        destination = dist / f"Angerona-Mini-Scanner-{target}.zip"
        subprocess.run(["/usr/bin/ditto", "-c", "-k", "--sequesterRsrc", "--keepParent",
                        str(path), str(destination)], check=True)
    elif WINDOWS:
        path = dist / BINARY
        with zipfile.ZipFile(dist / f"Angerona-Mini-Scanner-{target}.zip", "w", zipfile.ZIP_DEFLATED) as handle:
            for item in path.rglob("*"):
                if item.is_file():
                    handle.write(item, Path(PRODUCT) / item.relative_to(path))
    else:
        with tarfile.open(dist / f"Angerona-Mini-Scanner-{target}.tar.gz", "w:gz") as handle:
            handle.add(dist / BINARY, arcname=PRODUCT)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--archive")
    parser.add_argument("--archive-only", action="store_true")
    args = parser.parse_args()
    if args.archive_only and not args.archive:
        parser.error("--archive-only requires --archive")
    if not args.archive_only:
        build()
    if args.archive:
        archive(args.archive)
        if WINDOWS and not args.archive_only:
            build(windows_exe=True)
