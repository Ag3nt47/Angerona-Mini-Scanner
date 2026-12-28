"""Finding review and operator-confirmed response controls."""
from __future__ import annotations

from html import escape
import sys
from pathlib import Path, PurePosixPath, PureWindowsPath

from PySide6.QtCore import QTimer, QUrl
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import (QApplication, QDialog, QGridLayout, QHBoxLayout, QListWidget, QListWidgetItem,
                               QMessageBox, QPlainTextEdit, QTreeWidget, QTreeWidgetItem, QVBoxLayout)

from .interface import button, icon, label
from .response import ask_local, patch_guidance, respond_file
from .themeui import describe, tooltip_text
from .scans import MINER_NAMES, Result, elevated, miner_name, stop_miner
from .verification import record_action, scan_verification


class ReviewDialog(QDialog):
    def __init__(self, owner, title, findings):
        super().__init__(owner)
        self.owner, self.findings = owner, findings
        self.pending = None
        self.setWindowTitle(title)
        self.resize(760, 610)
        layout = QVBoxLayout(self)
        layout.addWidget(label(title, "MiniSection"))
        self.entries = QListWidget()
        self.entries.setMouseTracking(True)
        self.entries.setMaximumHeight(230)
        describe(self.entries, "Choose a finding to see its evidence and eligible actions.")
        for key, name, finding in findings:
            target = (f"PID {finding.pid}" if finding.pid else finding.path or
                      ("Reference" if not finding.actionable else "Review"))
            glyph = owner.widgets[key].scanner.icon if key in owner.widgets else "shield"
            row = QListWidgetItem(icon(glyph), f"{finding.title}\n{name}  ·  {target[:130]}")
            row.setToolTip(tooltip_text(f"{name} · {finding.title}\n{finding.detail}"))
            self.entries.addItem(row)
        if not findings:
            self.entries.addItem("No finding rows for this result.")
        layout.addWidget(self.entries)
        self.detail = QPlainTextEdit()
        self.detail.setReadOnly(True)
        self.detail.setAccessibleName("Finding reason, path, and process ID")
        describe(self.detail, "Selected evidence, patch guidance, or the result of a confirmed action.")
        layout.addWidget(self.detail, 1)
        self.status = label("", "MiniMeta", wrap=True)
        layout.addWidget(self.status)
        commands = QGridLayout()
        self.buttons = {}
        callbacks = (
            ("Kill process", lambda: self._respond("kill")),
            ("Isolate file", lambda: self._respond("isolate")),
            ("Delete file", lambda: self._respond("delete")),
            ("Block miner", lambda: self._respond("block")),
            ("Suggest patch", self._patch), ("Ask AI", self._ask),
            ("Kill / remove all…", self._bulk),
        )
        for count, (name, callback) in enumerate(callbacks):
            control = button(name)
            control.clicked.connect(callback)
            commands.addWidget(control, count // 4, count % 4)
            self.buttons[name] = control
        close = button("Close")
        close.clicked.connect(self.accept)
        tree = button("File tree", "layers")
        tree.clicked.connect(self._file_tree)
        self.buttons["File tree"] = tree
        commands.addWidget(tree, 1, 3)
        preview = button("Open Patch Preview", "shield")
        preview.clicked.connect(self._open_patch_preview)
        commands.addWidget(preview, 2, 0, 1, 2)
        commands.addWidget(close, 2, 3)
        layout.addLayout(commands)
        self.entries.currentRowChanged.connect(self._refresh)
        self.entries.setCurrentRow(0)
        self._refresh()

    def _selection(self):
        index = self.entries.currentRow()
        return self.findings[index] if 0 <= index < len(self.findings) else None

    def _eligible(self, record, action):
        if not record or elevated() or self.owner.scanning:
            return False
        key, _, finding = record
        if not finding.actionable:
            return False
        if action in {"kill", "block"}:
            process = finding.process
            if (not process or not process.get("exe") or not process.get("create_time")
                    or finding.pid != process.get("pid")
                    or (finding.pid, process["create_time"]) in self.owner.responded_processes):
                return False
            if key == "miner":
                return miner_name(process["exe"]) in MINER_NAMES
            from .activity_checks import BOT_LABELS, RELAYS
            permitted = {"botnet": BOT_LABELS, "behavior": MINER_NAMES, "bandwidth": RELAYS}
            return (finding.tripwire and finding.file is not None
                    and Path(process["exe"]) == finding.file.path
                    and miner_name(process["exe"]) in permitted.get(key, ())
                    and miner_name(process.get("name", "")) == miner_name(process["exe"]))
        return finding.file is not None and finding.file not in self.owner.responded_files

    def _refresh(self, _row=None):
        record = self._selection()
        if record:
            _, name, finding = record
            lines = [finding.title, f"Scanner  {name}", f"Reason  {finding.detail}"]
            if finding.pid is not None:
                lines.append(f"PID  {finding.pid}")
            if finding.path:
                lines.append(f"Path  {finding.path}")
            if finding.file:
                lines.append(f"SHA-256  {finding.file.digest}")
            self.detail.setPlainText("\n\n".join(lines))
        else:
            self.detail.clear()
        for label_name, action in (("Kill process", "kill"), ("Isolate file", "isolate"),
                                   ("Delete file", "delete"), ("Block miner", "block")):
            self.buttons[label_name].setEnabled(self.pending is None and self._eligible(record, action))
        self.buttons["Block miner"].setText("Block executable" if record and record[0] in {"botnet", "bandwidth"}
                                            else "Block miner")
        for name in ("Suggest patch", "Ask AI"):
            self.buttons[name].setEnabled(bool(record) and self.pending is None)
        self.buttons["File tree"].setEnabled(bool(record and record[2].path))
        self.buttons["Kill / remove all…"].setEnabled(
            self.pending is None and any(row[0] not in {"botnet", "behavior", "bandwidth"} and
                                         (self._eligible(row, "kill") or self._eligible(row, "delete"))
                                         for row in self.findings))

    def _confirm(self, title, message):
        safe = "<p>" + escape(message).replace("\n", "<br>") + "</p>"
        return QMessageBox.question(self, title, safe, QMessageBox.StandardButton.Yes |
                                    QMessageBox.StandardButton.No, QMessageBox.StandardButton.No) == QMessageBox.StandardButton.Yes

    def _respond(self, action):
        record = self._selection()
        if not self._eligible(record, action):
            return
        _, _, finding = record
        target = (f"PID {finding.pid} · {finding.path or finding.title}" if action in {"kill", "block"}
                  else finding.path)
        prompts = {"kill": "Force-stop this process?", "isolate": "Move this file into local quarantine?",
                   "delete": "Permanently delete this file?", "block": "Stop the process and block its exact executable for this session?"}
        if record[0] in {"botnet", "bandwidth", "behavior"}:
            if not self._confirm("Verify authorization", "This program may be legitimate. Have you confirmed "
                                 f"that its use is unauthorized?\n\n{target}"):
                return
        if (self._confirm("Confirm response", f"{prompts[action]}\n\n{target}")
                and self._eligible(record, action)):
            self._begin(lambda: self._execute(action, [record]), self._action_result, "Applying response…")

    def _bulk(self):
        options = QDialog(self)
        options.setWindowTitle("Kill or remove eligible findings")
        layout = QVBoxLayout(options)
        layout.addWidget(label("Choose a bulk response for the findings in this review.", "MiniMuted", wrap=True))
        for action, title in (("kill", "Kill eligible processes"), ("isolate", "Isolate eligible files"),
                              ("delete", "Permanently delete eligible files")):
            eligible = {}
            for row in self.findings:
                if self._eligible(row, action) and row[0] not in {"botnet", "behavior", "bandwidth"}:
                    item = row[2]
                    key = (item.pid, item.process["create_time"]) if action == "kill" else item.file.path
                    eligible[key] = row
            targets = list(eligible.values())
            control = button(f"{title} ({len(targets)})")
            control.setEnabled(bool(targets))

            def act(_checked=False, operation=action, records=targets, header=title):
                summary = "\n".join(
                    (f"PID {item.pid} · {item.path or item.title}" if operation == "kill" else str(item.file.path))
                    for _, _, item in records[:12]
                )
                if len(records) > 12:
                    summary += f"\n… and {len(records) - 12} more"
                if self._confirm(header, f"Apply this action to {len(records)} verified target(s)?\n\n{summary}"):
                    if not all(self._eligible(record, operation) for record in records):
                        self.status.setText("Eligibility changed. Review a fresh scan.")
                        options.reject()
                        return
                    options.accept()
                    self._begin(lambda: self._execute(operation, records), self._action_result, "Applying bulk response…")

            control.clicked.connect(act)
            layout.addWidget(control)
        close = button("Cancel")
        close.clicked.connect(options.reject)
        layout.addWidget(close)
        options.exec()

    def _execute(self, action, records):
        from .response import MAX_FILE
        from .storage import sha256_file
        from pathlib import Path
        import psutil

        completed, errors = [], []
        receipt_failed = False
        for key, _, item in records:
            try:
                fingerprint = None
                if action in {"kill", "block"}:
                    from .response import user_file
                    if key != "miner":
                        if item.file is None or user_file(Path(item.process["exe"])) != item.file:
                            raise ValueError("The executable changed. Run a new scan.")
                        fingerprint = item.file.digest
                    elif action == "block" or item.file:
                        if miner_name(item.process["exe"]) not in MINER_NAMES:
                            raise ValueError("This process no longer matches a known miner.")
                        fingerprint = sha256_file(Path(item.process["exe"]), MAX_FILE)
                        if item.file and item.file.digest != fingerprint:
                            raise ValueError("Executable fingerprint changed.")
                    stop_miner(item.process, expected_hash=fingerprint, force=action == "kill")
                    result = f"Stopped PID {item.pid}"
                else:
                    result = respond_file(item.file, self.owner.root, delete=action == "delete")
                try:
                    record_action(self.owner.root, action, item, fingerprint=fingerprint)
                except (OSError, ValueError, TypeError, RuntimeError):
                    receipt_failed = True
                    result += " · Verification record could not be saved"
                completed.append((item, action, result, fingerprint))
            except (ValueError, OSError, psutil.Error) as exc:
                errors.append(f"{item.title} · {str(exc)[:250]}")
        verification = None
        if receipt_failed:
            verification = Result("limited", "Could not save all response records. Run a fresh scan.",
                                  report={"kind": "verification", "gaps": 1})
        elif completed:
            import threading
            try:
                verification = scan_verification(lambda *_: None, threading.Event(), self.owner.tools)
            except (ValueError, RuntimeError, OSError, psutil.Error):
                verification = Result("limited", "Verification could not run. Recheck before assuming removal.",
                                      report={"kind": "verification", "gaps": 1})
        return completed, errors, verification

    def _action_result(self, outcome):
        completed, errors, verification = outcome
        for item, action, result, fingerprint in completed:
            if action in {"kill", "block"}:
                self.owner.responded_processes.add((item.pid, item.process["create_time"]))
            else:
                self.owner.responded_files.add(item.file)
            if action == "block" and fingerprint:
                self.owner.last_guard_checks.clear()
                self.owner.guarded.add(fingerprint)
                self.owner.guard_timer.start()
            self.owner._activity(result)
        total = f"{len(completed)} response action(s) completed · {len(errors)} errors"
        if verification is not None:
            self.owner._verification_result(verification)
            total += "\nVerification · " + verification.message
        self.status.setText(total)
        self.detail.setPlainText("\n".join([total, *(row[2] for row in completed), *errors]))
        self._refresh_buttons_only()

    def _refresh_buttons_only(self):
        text = self.detail.toPlainText()
        self._refresh()
        self.detail.setPlainText(text)

    def _file_tree(self):
        record = self._selection()
        if not record or not record[2].path:
            return
        raw = record[2].path
        locator = QDialog(self)
        locator.setWindowTitle("Suspect location")
        locator.resize(690, 420)
        layout = QVBoxLayout(locator)
        header = label("Suspect location", "MiniSection")
        layout.addWidget(header)
        path_text = QPlainTextEdit(raw)
        path_text.setReadOnly(True)
        path_text.setMaximumHeight(70)
        path_text.setAccessibleName("Full suspect location")
        layout.addWidget(path_text)
        parsed = PureWindowsPath(raw) if "\\" in raw and not raw.startswith("/") else PurePosixPath(raw)
        tree = QTreeWidget()
        tree.setMouseTracking(True)
        tree.setHeaderLabel("Path hierarchy")
        describe(tree, "Each nested row is a component of the selected full location.")
        parent = tree.invisibleRootItem()
        for index, part in enumerate(parsed.parts):
            node = QTreeWidgetItem([part])
            node.setToolTip(0, tooltip_text(str(parsed.parents[len(parsed.parts) - index - 2]) if index + 1 < len(parsed.parts) else raw))
            node.setIcon(0, icon("layers" if index + 1 < len(parsed.parts) else "box"))
            parent.addChild(node)
            parent = node
        tree.expandAll()
        if parsed.parts:
            tree.setCurrentItem(parent)
            tree.scrollToItem(parent)
        layout.addWidget(tree, 1)
        row = QHBoxLayout()
        copy = button("Copy full location")
        copy.clicked.connect(lambda: QApplication.clipboard().setText(raw))
        row.addWidget(copy)
        folder = button("Open containing folder")
        native = Path(raw)
        if native.is_absolute() and not raw.startswith(("//", "\\")) and native.parent.is_dir():
            folder.clicked.connect(lambda: QDesktopServices.openUrl(QUrl.fromLocalFile(str(native.parent))))
            row.addWidget(folder)
        row.addStretch()
        close = button("Close")
        close.clicked.connect(locator.accept)
        row.addWidget(close)
        layout.addLayout(row)
        locator.exec()

    def _patch(self):
        if record := self._selection():
            finding = record[2]
            if advisory := finding.patch:
                fixes = ", ".join(advisory["fixed"]) or "No fixed version listed"
                self.detail.setPlainText(f"{advisory['id']} · {advisory['name']}\n\n"
                                         f"Installed {advisory['installed']}\nPublished fix versions: {fixes}\n\n"
                                         f"https://osv.dev/vulnerability/{advisory['id']}")
            else:
                self.detail.setPlainText(f"Patch guidance · {record[1]}\n\n{patch_guidance(record[0])}")

    def _open_patch_preview(self):
        self.owner._show_page(3)
        self.accept()

    def _ask(self):
        if record := self._selection():
            key, _, finding = record
            category = ("process indicator" if finding.pid else "file artifact" if finding.path
                        else "security control or contextual indicator")
            self._begin(lambda: ask_local(key, category, sys.platform),
                        lambda text: self.detail.setPlainText("Local Ollama guidance\n\n" + text),
                        "Asking local Ollama…")

    def _begin(self, work, callback, message):
        self.status.setText(message)
        self.pending = self.owner.workers.submit(work)
        self._refresh()
        self._observe(callback)

    def _observe(self, callback):
        if self.pending is None:
            return
        if not self.pending.done():
            QTimer.singleShot(120, self, lambda: self._observe(callback))
            return
        future, self.pending = self.pending, None
        try:
            outcome = future.result()
        except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
            self.status.setText(str(exc) or "The operation could not be completed.")
            self._refresh()
            return
        self.status.clear()
        self._refresh()
        callback(outcome)

    def reject(self):
        if self.pending is None:
            super().reject()

    def accept(self):
        if self.pending is None:
            super().accept()
