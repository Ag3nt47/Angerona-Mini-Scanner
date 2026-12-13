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
with tempfile.TemporaryDirectory() as directory:
    receipt = Path(directory) / "receipt.json"
    env = dict(os.environ, QT_QPA_PLATFORM="offscreen")
    run = subprocess.run([str(executable), "--self-test", str(receipt)], timeout=120, env=env)
    if not receipt.is_file():
        raise SystemExit(f"Companion smoke test did not return a receipt (exit {run.returncode}).")
    result = json.loads(receipt.read_bytes())
    if run.returncode or result.get("ok") is not True:
        raise SystemExit(result.get("error", "Companion smoke test did not complete."))
    print(f"Packaged Qt startup verified. Zero Breach {result['engine']}: {result['engine_probe']}.")
