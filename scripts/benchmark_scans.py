"""Local synthetic Mini Scanner timings. Run with python -m scripts.benchmark_scans."""
import hashlib
import json
import os
from pathlib import Path
from statistics import median
import sys
import tempfile
import threading
import time
from unittest.mock import patch

from mini_scanner import scans
from mini_scanner.tools import Tools, pack_id


def timed(name, operation, repeats=7):
    operation()
    elapsed = []
    cpu = []
    for _ in range(repeats):
        start, active = time.perf_counter(), time.process_time()
        operation()
        elapsed.append(time.perf_counter() - start)
        cpu.append(time.process_time() - active)
    print(f"{name}: median {median(elapsed) * 1000:.2f} ms, "
          f"parent CPU {median(cpu) * 1000:.2f} ms ({repeats} trials)")


def packs(root):
    # All packs contain one match against the same synthetic executable.
    sample = root / "sample.bin"
    sample.write_bytes(bytes(32 * 1024 * 1024))
    digest = scans.sha256_file(sample, sample.stat().st_size)
    tools = Tools(root)
    for i in range(8):
        repo = f"example/pack-{i}"
        key = pack_id(repo)
        rules = [{"type": "process_sha256", "value": digest, "title": "test"}]
        raw = json.dumps({"name": key, "schema": 1, "rules": rules}).encode()
        checksum = hashlib.sha256(raw).hexdigest()
        (tools.root / f"{key}-{checksum}.pack").write_bytes(raw)
        (tools.root / f"{key}.json").write_text(json.dumps({
            "repo": repo, "name": key, "tag": "1.0.0", "sha256": checksum,
        }), encoding="utf-8")

    batch = scans.ScanBatch(tools, threading.Event())
    batch.scanners = tuple(row for row in batch.scanners if row.key in batch.packs)
    processes = [{"name": sample.name, "exe": str(sample), "pid": 42}]

    def run():
        result = batch.run(lambda _: None)
        assert len(batch.scanners) == 8
        assert all(result[row.key].result.report["matches"] == 1 for row in batch.scanners)

    with patch.object(scans, "process_data", return_value=(processes, 0)):
        timed("Eight rule packs, one 32 MiB executable", run)


def desktop(root):
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    from PySide6.QtWidgets import QApplication
    from mini_scanner.ui import MiniWindow, Update, stylesheet

    app = QApplication.instance() or QApplication([])
    app.setStyle("Fusion")
    app.setStyleSheet(stylesheet())
    with patch.object(MiniWindow, "_check_updates"):
        window = MiniWindow(root)
        window.scanning = window.started = True

        def render():
            for i in range(100):
                row = scans.Progress("miner", "running", i, i, "Matching test signatures")
                window._render(dict(window.last, miner=row))

        def download():
            for i in range(100):
                window._update_result(Update("app", "Mini Scanner", "downloading", "Test", i))

        timed(f"100 progress events, {len(window.widgets)} cards (offscreen UI updates only)", render)
        timed("100 download progress events (offscreen UI updates only)", download)
        window.close()
        app.processEvents()


def main():
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder)
        desktop(root)
        packs(root)

    def child():
        result = scans.command([sys.executable, "-c", "print('ok')"], threading.Event())
        assert result[0] == 0 and result[1].strip() == "ok"

    timed("Short Python child", child)


if __name__ == "__main__":
    main()
