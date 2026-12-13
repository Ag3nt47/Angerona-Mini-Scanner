"""Inspect a proposed tool release before downloading or activating it."""
from __future__ import annotations

from PySide6.QtCore import QTimer, Qt, QUrl
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import (QComboBox, QDialog, QFormLayout, QHBoxLayout, QLineEdit,
                               QPlainTextEdit, QVBoxLayout)

from .advanced import CLAM_REPO, CURATED, curated_assets, release_asset
from .interface import button, label
from .themeui import describe, tooltip_text
from .tools import MAX_PACK, PACK_ASSET, repo_name, version


class AddToolDialog(QDialog):
    def __init__(self, owner):
        super().__init__(owner)
        self.owner = owner
        self.selection = None
        self.pending = None
        self.setWindowTitle("Add tool / scan")
        self.resize(650, 410)
        layout = QVBoxLayout(self)
        layout.addWidget(label("Add tool / scan", "MiniSection"))
        layout.addWidget(label("Check the release and its published digest before you download.", "MiniMuted"))
        form = QFormLayout()
        self.kind = QComboBox()
        self.kind.addItem("Custom GitHub scanner pack", "pack")
        self.kind.addItem("YARA-X + YARA Forge Core", "yara")
        self.kind.addItem("Gitleaks", "gitleaks")
        self.kind.addItem("ClamAV · official installer", "clam")
        describe(self.kind, "Choose a curated scanner or enter a repository for a custom local indicator pack.")
        for index, tip in enumerate((
            "Install the declarative scan pack published by a GitHub repository.",
            "Use YARA-X with curated YARA Forge Core file signatures.",
            "Check local files for potential exposed credentials without retaining their values.",
            "Find an official ClamAV package or use an existing supported installation.",
        )):
            self.kind.setItemData(index, tooltip_text(tip), Qt.ItemDataRole.ToolTipRole)
        self.repository = QLineEdit()
        describe(self.repository, "GitHub owner/repository or full public repository URL.")

        self.repository.setPlaceholderText("owner/repository or https://github.com/owner/repository")
        form.addRow("Scanner", self.kind)
        form.addRow("GitHub repository", self.repository)
        layout.addLayout(form)
        self.detail = QPlainTextEdit()
        self.detail.setReadOnly(True)
        self.detail.setAccessibleName("GitHub release details")
        describe(self.detail, "Release version, asset name, size, and GitHub-published integrity digest.")
        layout.addWidget(self.detail, 1)
        actions = QHBoxLayout()
        self.check = button("Check GitHub", "update")
        self.install = button("Download & install", "plus", primary=True)
        self.open_release = button("View release", "arrow")
        self.close_button = button("Close")
        self.check.clicked.connect(self._check)
        self.install.clicked.connect(self._accept_download)
        self.open_release.clicked.connect(self._browse)
        self.close_button.clicked.connect(self.reject)
        for action in (self.check, self.open_release, self.install, self.close_button):
            actions.addWidget(action)
        layout.addLayout(actions)
        self.kind.currentIndexChanged.connect(self._edited)
        self.repository.textEdited.connect(lambda _text: self._edited())
        self.repository.returnPressed.connect(self._check)
        self._edited()

    def _edited(self):
        key = self.kind.currentData()
        self.selection = None
        self.install.setEnabled(False)
        self.open_release.setEnabled(False)
        self.install.setText("Open official download" if key == "clam" else "Download && install")
        describe(self.install, "Open the publisher’s release page." if key == "clam" else
                 "Download and verify the selected release before activation.")
        self.repository.setReadOnly(key != "pack")
        if key == "pack":
            if self.sender() is self.kind:
                self.repository.clear()
            text = "Required release asset: angerona-scan-pack.json\n\nAllowed local rules: process name, process SHA-256, or listening port."
        elif key == "clam":
            self.repository.setText(CLAM_REPO)
            text = "ClamAV uses the platform's official installer or package manager. Mini Scanner discovers compatible installations and scans local files when definitions are available."
        else:
            self.repository.setText(CURATED[key][1])
            text = ("Scans local files using published YARA rules. The matching YARA Forge rules are checked separately."
                    if key == "yara" else "Checks local Downloads and Desktop for credential indicators. Secret values are excluded from Mini Scanner results.")
        self.detail.setPlainText(text)

    def _check(self):
        if self.pending is not None:
            return
        key = self.kind.currentData()
        try:
            source = repo_name(self.repository.text())
        except ValueError as exc:
            self.detail.setPlainText(str(exc))
            return
        self.selection = None
        for widget in (self.kind, self.repository, self.check, self.install, self.open_release):
            widget.setEnabled(False)
        self.detail.setPlainText("Checking GitHub release metadata…")
        self.pending = self.owner.workers.submit(self._lookup, key, source)
        self._observe(key, source)

    @staticmethod
    def _lookup(key, source):
        if key == "clam":
            from .scans import MAC, WINDOWS

            suffix = "macos.universal.pkg" if MAC else "win.x64.zip" if WINDOWS else "linux.x86_64.deb"
            # ClamAV's platform packages can exceed the managed download limit
            # and use installers. Preview the official release page instead.
            from .tools import github_open
            import json

            with github_open(f"https://api.github.com/repos/{source}/releases/latest") as response:
                raw = response.read(1_048_577)
            if len(raw) > 1_048_576:
                raise ValueError("GitHub release metadata exceeds its size limit.")
            doc = json.loads(raw)
            tag = doc["tag_name"]
            if not tag.startswith("clamav-") or version(tag.removeprefix("clamav-")) is None:
                raise ValueError("The ClamAV release tag is unsupported.")
            asset = next((row for row in doc.get("assets", []) if row["name"].endswith(suffix)), None)
            if not asset:
                raise ValueError("An official package for this platform was not found.")
            return str(tag), f"https://github.com/{source}/releases/tag/{tag}", (), asset
        assets = ((release_asset(source, lambda _tag: PACK_ASSET),) if key == "pack" else curated_assets(key))
        if key == "pack" and (assets[0].size > MAX_PACK or version(assets[0].tag) is None):
            raise ValueError("The scan pack needs a numeric stable release and a JSON asset no larger than 256 KiB.")
        tag = assets[0].tag
        return tag, f"https://github.com/{source}/releases/tag/{tag}", assets, None

    def _observe(self, key, source):
        if not self.pending.done():
            QTimer.singleShot(110, self, lambda: self._observe(key, source))
            return
        future, self.pending = self.pending, None
        for widget in (self.kind, self.repository, self.check):
            widget.setEnabled(True)
        try:
            tag, release, assets, external = future.result()
        except (OSError, ValueError, TypeError, KeyError) as exc:
            self.detail.setPlainText(f"Check failed\n\n{exc}")
            return
        self.selection = key, source, release, assets
        lines = [f"Repository  {source}", f"Release  {tag}", ""]
        for item in assets:
            lines.extend((item.name, f"{item.size / (1024 * 1024):.2f} MiB · SHA-256 {item.digest}", ""))
        if external:
            lines.extend((external["name"], f"{external['size'] / (1024 * 1024):.2f} MiB",
                          external.get("digest") or "GitHub does not report a digest for this asset."))
        self.detail.setPlainText("\n".join(lines).strip())
        self.open_release.setEnabled(True)
        self.install.setEnabled(True)

    def _browse(self):
        if self.selection:
            QDesktopServices.openUrl(QUrl(self.selection[2]))

    def _accept_download(self):
        if not self.selection:
            return
        if self.selection[0] == "clam":
            self._browse()
        else:
            self.accept()

    def reject(self):
        if self.pending is None:
            super().reject()
