"""Read-only adapters for curated endpoint and dependency tools."""
from pathlib import Path
import json
import os
import re

from .storage import read_json, scratch_dir

LOCKFILES = {"package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "Cargo.lock",
             "go.mod", "pom.xml", "poetry.lock", "Pipfile.lock", "uv.lock", "requirements.txt",
             "composer.lock", "Gemfile.lock", "packages.lock.json", "pubspec.lock"}
INPUT_LABELS = {"osv": "Dependency lockfile", "hayabusa": "Exported Windows EVTX"}
MAX_INPUT = 128 * 1024**2


def select_input(key, value):
    file = Path(value).expanduser()
    if not file.is_absolute() or file.is_symlink():
        raise ValueError("Choose an absolute local file.")
    if str(file).startswith(("//", "\\\\")):
        raise ValueError("Choose a file stored on this computer.")
    path = file.resolve(strict=True)
    if not path.is_file() or path.stat().st_size > MAX_INPUT:
        raise ValueError("Select a regular file no larger than 128 MiB.")
    if (key == "osv" and path.name not in LOCKFILES) or (key == "hayabusa" and path.suffix.lower() != ".evtx"):
        raise ValueError(f"Select a supported {INPUT_LABELS[key].lower()}.")
    return path


def inputs(root):
    try:
        record = read_json(root / "scan-inputs.json", 8192)
        return {key: value for key, value in record.items() if key in INPUT_LABELS and isinstance(value, str)}
    except (OSError, ValueError, AttributeError):
        return {}


def safe_text(value, limit=200):
    return " ".join(str(value).split())[:limit]


def osquery_inventory(binary, work, update, stop):
    from .scans import Finding, Result, command

    def query(sql):
        status, output = command([binary, "--ephemeral", "--disable_extensions", "--json", sql],
                                 stop, work=work, timeout=35)
        try:
            rows = json.loads(output)
            return rows[0] if not status and len(rows) == 1 and isinstance(rows[0], dict) else {}
        except (ValueError, TypeError, KeyError):
            return {}

    checks = (
        ("Operating system", (("name", "name"), ("version", "version")), "SELECT name, version FROM os_version;"),
        ("Running processes", (("processes_total", "total"),), "SELECT count(*) AS total FROM processes;"),
        ("Listening ports", (("listening_total", "total"),), "SELECT count(*) AS total FROM listening_ports;"),
    )
    update(15, None, "Reading operating system, process, and listening-port inventory")
    inventory = query("SELECT name, version, (SELECT count(*) FROM processes) AS processes_total, "
                      "(SELECT count(*) FROM listening_ports) AS listening_total FROM os_version LIMIT 1;")
    findings, unavailable = [], []
    for index, (title, fields, fallback) in enumerate(checks):
        if all(key in inventory for key, _ in fields):
            row = {label: inventory[key] for key, label in fields}
        else:
            update(35 + 20 * index, None, f"Reading {title.lower()}")
            row = query(fallback)
        if not row:
            unavailable.append(title.lower())
            continue
        detail = " · ".join(f"{key}: {safe_text(value, 110)}" for key, value in row.items())
        findings.append(Finding(title, detail, actionable=False))
    return Result("limited" if unavailable else "clear",
                  ("Inventory incomplete · " + ", ".join(unavailable)) if unavailable
                  else "Read-only endpoint inventory is available in scanner details.", findings)


def scan(key, entry, root, update, stop):
    from .advanced import binary_limit
    from .archives import tree_digest
    from .scans import Finding, Result, command, verify_cancel
    from .storage import sha256_file

    path = None
    if key in INPUT_LABELS:
        source = inputs(root).get(key)
        if not source:
            return Result("limited", f"Choose a {INPUT_LABELS[key].lower()} in Tools & updates → Scan inputs.")
        path = select_input(key, source)

    executable = entry["binary"]
    if key in {"lynis", "hayabusa"}:
        if tree_digest(executable.parent) != entry.get("tree"):
            return Result("error", "Scanner files no longer match their verified installation.")
    elif sha256_file(executable, binary_limit(key)) != entry["binary_sha256"]:
        return Result("error", "Scanner binary no longer matches its verified installation.")
    binary = str(executable)
    update(0, None, "Preparing local scanner")
    with scratch_dir(key, root) as temp:
        work = Path(temp)
        if key == "osquery":
            return osquery_inventory(binary, work, update, stop)
        if key == "lynis":
            report = work / "report.dat"
            bundle = entry["binary"].parent
            update(20, None, "Auditing local hardening settings")
            # Lynis expands its profile and report paths without shell quoting.
            status, _ = command([binary, "audit", "system", "--usecwd", "--profile", "./default.prf",
                                 "--quick", "--no-colors", "--no-log", "--report-file", os.path.relpath(report, bundle)],
                                stop, work=work, cwd=bundle, timeout=260,
                                budget=100 * 1024**2)
            if status or not report.is_file() or report.stat().st_size > 2 * 1024**2:
                return Result("limited", "Lynis did not return a usable audit report.")
            findings = []
            for line in report.read_text(errors="replace").splitlines():
                verify_cancel(stop)
                kind, separator, value = line.partition("=")
                if not separator or kind not in {"warning[]", "suggestion[]"}:
                    continue
                code, _, text = value.partition("|")
                comment = text.split("|", 1)[0]
                findings.append(Finding(f"Lynis {safe_text(code, 30)}", safe_text(comment, 400)))
                if len(findings) >= 150:
                    break
            return Result("review" if findings else "clear",
                          f"{len(findings)} Lynis recommendations. Audit coverage reflects current permissions.", findings)

        report = work / "report.json"
        if key == "osv":
            config = work / "scanner.toml"
            config.touch()
            update(20, None, "Checking selected lockfile against OSV")
            status, _ = command([binary, "scan", "source", "--no-resolve", "--config", str(config),
                                 "--format", "json", "--output-file", str(report), "-L", f":{path}"],
                                stop, work=work, timeout=130, budget=100 * 1024**2)
            if status not in {0, 1} or not report.is_file():
                return Result("limited", "OSV-Scanner did not return a usable report.")
            payload = read_json(report, 16 * 1024**2)
            findings = []
            for result in payload.get("results", []):
                for row in result.get("packages", []):
                    package = row.get("package", {})
                    name = safe_text(package.get("name"), 110)
                    installed = safe_text(package.get("version"), 80)
                    ecosystem = safe_text(package.get("ecosystem"), 40)
                    for advisory in row.get("vulnerabilities", []):
                        identifier = advisory.get("id", "")
                        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{1,99}", identifier):
                            continue
                        fixed = sorted({safe_text(event["fixed"], 80) for affected in (advisory.get("affected") or [])
                                        if affected.get("package", {}).get("name") == name
                                        and affected.get("package", {}).get("ecosystem") == ecosystem
                                        for range_info in affected.get("ranges", []) for event in range_info.get("events", [])
                                        if event.get("fixed")})[:12]
                        detail = safe_text(advisory.get("summary") or "Known dependency vulnerability", 450)
                        findings.append(Finding(f"{identifier} · {name} {installed}", detail, path=str(path),
                                                patch={"id": identifier, "name": name, "installed": installed,
                                                       "fixed": fixed, "ecosystem": ecosystem}))
                        if len(findings) >= 150:
                            return Result("review", "Showing the first 150 dependency advisories.", findings)
            if status == 1 and not findings:
                return Result("limited", "OSV-Scanner flagged the lockfile without returning a usable advisory.")
            return Result("review" if findings else "clear", f"{len(findings)} dependency advisories in the selected lockfile.", findings)

        update(20, None, "Matching exported Windows events against local rules")
        status, _ = command([binary, "dfir-timeline", "--file", str(path), "--output", str(report),
                             "--output-type", "jsonl", "--no-wizard", "--no-color", "--quiet", "--quiet-errors",
                             "--rules", str(entry["binary"].parent / "rules")],
                            stop, work=work, cwd=entry["binary"].parent, timeout=220, budget=100 * 1024**2)
        if status or not report.is_file() or report.stat().st_size > 16 * 1024**2:
            return Result("limited", "Hayabusa did not return a usable event timeline.")
        findings = []
        with report.open(encoding="utf-8") as stream:
            for line in stream:
                verify_cancel(stop)
                if not line.strip():
                    continue
                event = json.loads(line)
                title = safe_text(event.get("RuleTitle") or event.get("Title") or "Windows log detection", 170)
                detail = " · ".join(safe_text(event.get(key, ""), 90) for key in ("Timestamp", "Level", "Channel") if event.get(key))
                findings.append(Finding(title, detail or "Rule matched an exported event.", path=str(path)))
                if len(findings) >= 150:
                    return Result("review", "Showing the first 150 timeline detections.", findings)
        return Result("review" if findings else "clear", f"{len(findings)} detections in the exported Windows event log.", findings)
