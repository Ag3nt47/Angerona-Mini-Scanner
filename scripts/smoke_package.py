"""Start the packaged interface and exercise Zero Breach's machine contract."""
from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

root = Path(__file__).resolve().parent.parent / "dist"
if sys.platform == "darwin":
    executable = root / "Angerona Mini Scanner.app/Contents/MacOS/Angerona Mini Scanner"
else:
    name = "AngeronaMiniScanner.exe" if sys.platform == "win32" else "AngeronaMiniScanner"
    executable = root / "AngeronaMiniScanner" / name
executables = [executable]
if sys.platform == "win32":
    portable = root / "Angerona-Mini-Scanner-windows-x64.exe"
    if portable.is_file():
        executables.append(portable)
for executable in executables:
    with tempfile.TemporaryDirectory() as directory:
        receipt = Path(directory) / "receipt.json"
        env = dict(os.environ, QT_QPA_PLATFORM="offscreen")
        run = subprocess.run([str(executable), "--self-test", str(receipt)], timeout=120, env=env)
        if not receipt.is_file():
            raise SystemExit(f"{executable.name} did not return a smoke-test receipt (exit {run.returncode}).")
        result = json.loads(receipt.read_bytes())
        if run.returncode or result.get("ok") is not True:
            raise SystemExit(result.get("error", f"{executable.name} failed its smoke test."))
        print(f"{executable.name}: packaged Qt startup verified. Zero Breach {result['engine']}: {result['engine_probe']}.")
