"""Patch Preview page with a review and approval boundary."""
from datetime import datetime
import threading

from PySide6.QtCore import QTimer
from PySide6.QtWidgets import QDialog, QHBoxLayout, QListWidget, QMessageBox, QPlainTextEdit, QVBoxLayout

from .interface import button, label
from .patches import discover, history, install_patch
from .storage import read_json
from .themeui import describe, tooltip_text


class PatchPanel:
    def __init__(self, owner):
        self.owner = owner
        self.rows = []
        self.future = None
        self.job = None
        self.busy_install = False
        self.stop = threading.Event()
        self.built = False
        page = owner._page("Patch Preview", "Review an offered update and approve one exact version.")
        toolbar = QHBoxLayout()
        self.refresh = button("Check for patches", "update", primary=True)
        self.refresh.clicked.connect(self.start)
        toolbar.addWidget(self.refresh)
        self.approve = button("Approve selected patch", "shield")
        describe(self.approve, "Review the exact selection and ask the operating system to install it.")
        self.approve.setEnabled(False)
        self.approve.clicked.connect(self.confirm)
        toolbar.addWidget(self.approve)
        self.log = button("Patch history")
        self.log.clicked.connect(self.show_history)
        toolbar.addWidget(self.log)
        advisory = button("Dependency advisories")
        advisory.clicked.connect(self.advisories)
        toolbar.addWidget(advisory)
        toolbar.addStretch()
        page.addLayout(toolbar)
        self.status = label("Ready to check the operating system's update provider.", "MiniMuted", wrap=True)
        page.addWidget(self.status)
        self.items = QListWidget()
        describe(self.items, "Select an offered update to see its version, source, and restart information.")
        self.items.currentRowChanged.connect(self.changed)
        page.addWidget(self.items, 2)
        self.details = QPlainTextEdit()
        self.details.setReadOnly(True)
        self.details.setPlaceholderText("Select an update to review its details.")
        page.addWidget(self.details, 2)

    def start(self):
        if self.future:
            return
        self.built = True
        self.job = None
        self.stop.clear()
        self.items.clear()
        self.rows = []
        self.details.clear()
        self.status.setText("Checking the operating system's update provider…")
        self.launch(lambda: discover(self.stop))

    def confirm(self):
        index = self.items.currentRow()
        if self.future or not 0 <= index < len(self.rows):
            return
        patch = self.rows[index]
        if QMessageBox.question(self.owner, "Approve this patch",
                                f"Install {patch.title} ({patch.offered or 'offered version'}) from {patch.source}?"
                                f"\nRestart  {patch.restart}\n\nThe system installer may ask for administrator authorization.",
                                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                                QMessageBox.StandardButton.No) != QMessageBox.StandardButton.Yes:
            return
        self.job = patch
        self.busy_install = True
        self.status.setText("Checking the exact version again and preparing the approved installation…")
        self.launch(lambda: install_patch(patch, self.stop))

    def launch(self, work):
        self.refresh.setEnabled(False)
        self.approve.setEnabled(False)
        self.future = self.owner.workers.submit(work)
        QTimer.singleShot(170, self.owner, self.poll)

    def poll(self):
        if not self.future.done():
            QTimer.singleShot(170, self.owner, self.poll)
            return
        future, self.future = self.future, None
        self.refresh.setEnabled(True)
        self.busy_install = False
        try:
            outcome = future.result()
        except Exception as exc:
            outcome = str(exc) or "The patch operation was interrupted."
        if self.job:
            try:
                history(self.owner.root, self.job, outcome)
            except OSError:
                outcome += " The result could not be saved to patch history."
            self.status.setText(outcome)
            self.details.setPlainText(outcome)
            self.items.clear()
            self.rows = []
            self.job = None
        elif isinstance(outcome, list):
            self.rows = outcome
            for patch in self.rows:
                self.items.addItem(f"{patch.title}\n{patch.offered or 'Offered version'}  ·  {patch.source}")
                self.items.item(self.items.count() - 1).setToolTip(tooltip_text(patch.detail or patch.title))
            self.status.setText(f"{len(outcome)} available update(s). Select one to review." if outcome else
                                "The update provider reports no available patches.")
        else:
            self.status.setText(outcome)

    def changed(self, index):
        active = 0 <= index < len(self.rows)
        self.approve.setEnabled(active and not self.future)
        if active:
            item = self.rows[index]
            self.details.setPlainText(
                f"{item.title}\n\nInstalled version  {item.current or 'Not supplied by provider'}\n"
                f"Offered version  {item.offered or 'Not supplied by provider'}\nSource  {item.source}\n"
                f"Download  {item.size or 'Not supplied by provider'}\nRestart  {item.restart}\n\n{item.detail}")

    def advisories(self):
        from .scans import load_review

        saved = load_review(self.owner.root)
        result = saved[1].get("osv") if saved else None
        findings = [item for item in result.result.findings if item.patch] if result and result.result else []
        dialog = QDialog(self.owner)
        dialog.setWindowTitle("OSV dependency advisories")
        dialog.resize(720, 490)
        layout = QVBoxLayout(dialog)
        layout.addWidget(label("Dependency advisories", "MiniSection"))
        layout.addWidget(label("Review reported fixed versions before changing the project's dependencies.", "MiniMuted"))
        entries = QListWidget()
        for item in findings:
            entries.addItem(item.title)
        layout.addWidget(entries, 1)
        detail = QPlainTextEdit()
        detail.setReadOnly(True)
        detail.setPlaceholderText("Run OSV-Scanner against a dependency lockfile to populate this view.")
        layout.addWidget(detail, 2)

        def selected(index):
            if 0 <= index < len(findings):
                entry = findings[index].patch
                fixed = ", ".join(entry["fixed"]) or "No fixed version listed"
                detail.setPlainText(f"{findings[index].detail}\n\nInstalled  {entry['installed']}\n"
                                    f"Reported fixes  {fixed}\nhttps://osv.dev/vulnerability/{entry['id']}")

        entries.currentRowChanged.connect(selected)
        entries.setCurrentRow(0)
        close = button("Close")
        close.clicked.connect(dialog.accept)
        layout.addWidget(close)
        dialog.exec()

    def show_history(self):
        try:
            data = read_json(self.owner.root / "patch-history.json", 128 * 1024)
            entries = [f"{datetime.fromtimestamp(row['time']):%Y-%m-%d %H:%M} · {row['title']}\n"
                       f"{row['version']} · {row['source']}\n{row['outcome']}" for row in reversed(data)]
        except (OSError, ValueError, TypeError, KeyError):
            entries = []
        self.details.setPlainText("\n\n".join(entries) or "No patch installations have been recorded.")
