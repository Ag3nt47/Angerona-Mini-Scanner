"""Application, headless scan, and isolated scanner-engine entry points."""
from __future__ import annotations

import argparse
import os
from pathlib import Path
import runpy
import signal
import sys
import threading
import time


def zero_child(args):
    from mini_scanner.scans import elevated

    if elevated():
        return 1
    path, *engine_args = args
    if len(engine_args) < 2 or engine_args[-2] != "--mini-output":
        return 1
    output = engine_args[-1]
    sys.argv = [path, *engine_args[:-2]]
    with open(output, "w", encoding="utf-8", errors="replace", buffering=1) as stream:
        sys.stdout = sys.stderr = stream
        try:
            runpy.run_path(path, run_name="__main__")
        except SystemExit as exc:
            return exc.code
        except Exception:
            import traceback
            traceback.print_exc(file=stream)
            return 1
    return 0


def headless(directory):
    from mini_scanner.scans import ScanBatch, public_report, store_review
    from mini_scanner.storage import cleanup_temporary, data_dir, write_json
    from mini_scanner.tools import Tools

    directory = Path(directory).resolve(strict=True)
    if not directory.is_dir():
        return 1
    stop = threading.Event()
    done = threading.Event()
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, lambda *_: stop.set())

    def watch():
        while not done.wait(0.3):
            if (directory / "cancel").exists() or not directory.is_dir():
                stop.set()
                return

    threading.Thread(target=watch, daemon=True, name="HeadlessScanCancel").start()
    root = data_dir()
    cleanup_temporary(root)
    batch = ScanBatch(Tools(root), stop)
    last_report = 0.0

    def publish(state):
        nonlocal last_report
        now = time.monotonic()
        if now - last_report >= 0.18 and directory.is_dir():
            write_json(directory / "progress.json", public_report(batch.scanners, state, finished=False))
            last_report = now

    try:
        state = batch.run(publish)
        report = public_report(batch.scanners, state, finished=True)
        if directory.is_dir():
            write_json(directory / "progress.json", report)
        if not stop.is_set():
            write_json(root / "latest-summary.json", report)
            store_review(root, batch.scanners, state)
        return 0 if not stop.is_set() else 2
    finally:
        done.set()


def self_test(path):
    from tempfile import TemporaryDirectory

    from mini_scanner.scans import describe_zero, elevated
    from mini_scanner.storage import write_json
    from mini_scanner.tools import Tools
    from mini_scanner.ui import launch
    receipt = Path(path).resolve()
    try:
        with TemporaryDirectory() as temp:
            root = Path(temp)
            engine, version = Tools(root).zero_engine()
            probe = "verified metadata"
            if elevated():
                # The engine refuses to run elevated, so check what it would import instead.
                from mini_scanner.engine_imports import missing
                absent = missing(Path(engine).read_text(encoding="utf-8"))
                if absent:
                    raise RuntimeError("This package lacks modules Zero Breach needs: " + ", ".join(absent))
                probe = "verified bundled digest and imports (elevated session)"
            else:
                describe_zero(engine, version, threading.Event(), root=root)
            if launch(verification_root=root) != 0:
                raise RuntimeError("The desktop startup check did not complete.")
        write_json(receipt, {"ok": True, "engine": version, "engine_probe": probe})
        return 0
    except Exception as exc:
        write_json(receipt, {"ok": False, "error": f"{type(exc).__name__}: {exc}"})
        return 1


def main():
    if sys.argv[1:2] == ["--zero-engine"]:
        return zero_child(sys.argv[2:])
    parser = argparse.ArgumentParser(prog="Angerona Mini Scanner")
    parser.add_argument("--headless-scan", metavar="PRIVATE_RESULTS_DIRECTORY")
    parser.add_argument("--update-probe", metavar="RECEIPT", help=argparse.SUPPRESS)
    parser.add_argument("--apply-app-update", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--self-test", metavar="RECEIPT", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.update_probe:
        # Also verify the packaged Qt and desktop dependencies after relocation.
        if getattr(sys, "frozen", False):
            from mini_scanner.ui import MiniWindow  # noqa: F401
        from mini_scanner import VERSION
        from mini_scanner.storage import write_json
        write_json(Path(args.update_probe).resolve(), {"version": VERSION})
        return 0
    if args.apply_app_update:
        from mini_scanner.app_updates import apply_staged
        from mini_scanner.storage import data_dir
        return apply_staged(data_dir())
    if args.self_test:
        return self_test(args.self_test)
    if args.headless_scan:
        return headless(args.headless_scan)
    from mini_scanner.ui import launch

    return launch()


if __name__ == "__main__":
    raise SystemExit(main())
