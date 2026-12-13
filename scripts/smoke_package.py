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
    subprocess.run([str(executable), "--self-test", str(receipt)], check=True, timeout=120, env=env)
    result = json.loads(receipt.read_bytes())
    if result.get("ok") is not True:
        raise SystemExit("Companion smoke test did not complete.")
    print(f"Packaged Qt interface and Zero Breach {result['engine']} verified.")
