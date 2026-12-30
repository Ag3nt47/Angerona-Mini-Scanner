"""Angerona Mini Scanner desktop control surface."""
from __future__ import annotations

from collections import deque
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
import http.client
import math
import platform
import shutil
import subprocess
from pathlib import Path
import sys
import threading
import time

import psutil
from PySide6.QtCore import QEvent, QLockFile, QSize, Qt, QTimer, QUrl, Signal
from PySide6.QtGui import QDesktopServices, QIcon
from PySide6.QtWidgets import (QAbstractButton, QApplication, QCheckBox, QDialog, QFileDialog, QGridLayout,
                               QHBoxLayout, QLineEdit, QListWidget,
                               QMainWindow, QMessageBox, QPlainTextEdit, QScrollArea,
                               QSizePolicy, QStackedWidget, QVBoxLayout, QWidget)

from . import VERSION, requirements, intelligence
from .add_tool import AddToolDialog
from .advanced import AdvancedTools, CURATED, TOOL_DETAILS, locate_clam
from .app_updates import AppUpdates
from .interface import (ACCENT, Radar, STATE_COLORS, STATE_NAMES, Track, button, card,
                        icon, label, stylesheet)
from .patch_panel import PatchPanel
from .project_scans import INPUT_LABELS, inputs, select_input
from .review import ReviewDialog
from .scanner_view import ScannerDialog
from .scan_schedule import ScanSchedule
from .scans import (BUILTINS, BUNDLED, TRIPWIRE_KEYS, Cancelled, Progress, ScanBatch, command, describe_zero, load_review,
                    no_actions, process_data, public_report, stop_miner, store_review)
from .watch_panel import WatchPanel
from .signal_bridge import SignalBridge, executable
from .storage import ASSETS, cleanup_temporary, data_dir, read_json, sha256_file, write_json
from .themeui import bind_hover, describe, install_hover_descriptions, tooltip_text
from .tools import ZERO_REPO, Tools, Update, pack_id, repo_name

PLATFORM = {"Darwin": "macOS", "Windows": "Windows", "Linux": "Linux"}.get(platform.system(), platform.system())
TERMINAL = {"clear", "review", "limited", "error", "cancelled"}


# An update that is verified and ready restarts the app by itself once the app
# has been left alone for AUTO_IDLE seconds, after a visible countdown.
AUTO_IDLE = 15
AUTO_COUNTDOWN = 10
USER_INPUT = {QEvent.Type.MouseButtonPress, QEvent.Type.KeyPress, QEvent.Type.Wheel, QEvent.Type.TouchBegin}


class ScanCard(QAbstractButton):
    opened = Signal(str)

    def __init__(self, scanner):
        super().__init__()
        self.scanner = scanner
        self._displayed = None
        self.setObjectName("MiniScanCard")
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        self.setAccessibleName(f"Open {scanner.name} scanner details")
        bind_hover(self, f"{scanner.name} · {scanner.detail}. Click to open this scanner’s own report menu.", radius=23)
        self.clicked.connect(lambda: self.opened.emit(scanner.key))
        panel = card()
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.addWidget(panel)
        grid = QGridLayout(panel)
        grid.setContentsMargins(15, 14, 15, 13)
        grid.setHorizontalSpacing(10)
        grid.setVerticalSpacing(5)
        glyph = label()
        glyph.setPixmap(icon(scanner.icon).pixmap(20, 20))
        glyph.setFixedWidth(22)
        grid.addWidget(glyph, 0, 0, 2, 1, Qt.AlignmentFlag.AlignTop)
        name = label(scanner.name, "MiniTitle")
        name.setToolTip(scanner.name)
        grid.addWidget(name, 0, 1)
        grid.addWidget(label(scanner.detail, "MiniMeta"), 1, 1, 1, 2)
        self.state = label("", "MiniMeta")
        self.state.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
        grid.addWidget(self.state, 0, 2)
        self.track = Track()
        describe(self.track, f"Measured workflow progress for {scanner.name}.")
        grid.addWidget(self.track, 2, 0, 1, 3)
        self.now = label("", "MiniTask")
        grid.addWidget(self.now, 3, 0, 1, 2)
        self.percent = label("", "MiniNumber")
        describe(self.percent, f"{scanner.name} overall workflow progress.")
        self.percent.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
        grid.addWidget(self.percent, 3, 2)
        grid.setColumnStretch(1, 1)

    def paintEvent(self, _event):  # noqa: N802 - The child frame paints the card.
        pass

    def keyPressEvent(self, event):  # noqa: N802 - Qt callback
        if event.key() in {Qt.Key.Key_Return, Qt.Key.Key_Enter}:
            self.click()
            event.accept()
        else:
            super().keyPressEvent(event)

    def display(self, progress):
        # A batch publishes all the cards when any one scanner advances.
        fields = (progress.state, progress.overall, progress.current, progress.task)
        if fields == self._displayed:
            return
        if self._displayed is None or progress.state != self._displayed[0] or progress.key == "verification":
            title = "Idle" if no_actions(progress) else STATE_NAMES[progress.state]
            tone = STATE_COLORS["waiting" if no_actions(progress) else progress.state]
            self.state.setText(title)
            self.state.setStyleSheet(f"color: {tone}; font-weight: 700;")
            describe(self.state, f"{self.scanner.name} status · {title}.")
        self._displayed = fields
        self.percent.setText("—" if progress.state == "unavailable" else f"{progress.overall}%")
        self.track.set_value(progress.overall)
        current = f"{progress.current}%" if progress.current is not None else "—"
        detail = f"{progress.task} · Task {current}" if progress.state == "running" else progress.task
        self.now.setText(detail if len(detail) < 62 else detail[:59] + "…")
        describe(self.now, detail)
        self.now.setAccessibleName(detail)


class MiniWindow(QMainWindow):
    scan_event = Signal(object)
    scan_done = Signal(object)
    update_event = Signal(object)
    update_done = Signal()
    guard_event = Signal(str)
    definitions_event = Signal(str, str, int)

    def __init__(self, root):
        super().__init__()
        self.root = root
        cleanup_temporary(root)
        self.tools = Tools(root)
        self.advanced = AdvancedTools(root)
        self.app_updates = AppUpdates(root)
        self.restart_for_update = False
        self.auto_record = None
        self.auto_deadline = None
        self.last_input = 0.0
        self.stop = threading.Event()
        self.update_stop = threading.Event()
        self.guard_stop = threading.Event()
        self.workers = ThreadPoolExecutor(max_workers=3)
        self.updating = self.scanning = self.guard_busy = self.started = False
        self.responded_files = set()
        self.responded_processes = set()
        self.guarded = set()
        self.last_guard_checks = set()
        self.updates = {}
        self.log_entries = deque(maxlen=80)
        self.trace_seen = {}
        self.messages = deque(maxlen=100)
        self.current_page = 0
        self.batch = ScanBatch(self.tools, self.stop)
        self.last = dict(self.batch.progress)
        self.scan_event.connect(self._render)
        self.scan_done.connect(self._scan_complete)
        self.update_event.connect(self._update_result)
        self.update_done.connect(self._updates_complete)
        self.guard_event.connect(self._activity)
        self.bridge = SignalBridge(self)
        self.setWindowTitle("Angerona Mini Scanner")
        self.setMinimumSize(900, 640)
        self.resize(1120, 789)
        self.setWindowIcon(QIcon(str(ASSETS / "mini-scanner.png")))
        surface = QWidget()
        surface.setObjectName("MiniWindow")
        self.setCentralWidget(surface)
        base = QHBoxLayout(surface)
        base.setContentsMargins(0, 0, 0, 0)
        base.setSpacing(0)
        self.stack = QStackedWidget()
        base.addWidget(self._sidebar())
        content = QVBoxLayout()
        content.setSpacing(0)
        self.watch = WatchPanel(self)
        content.addWidget(self.watch)
        self.definition_status = label("Definitions · Waiting for startup check", "MiniMeta", wrap=True)
        self.definition_status.setContentsMargins(20, 6, 20, 0)
        content.addWidget(self.definition_status)
        self.definitions_event.connect(self._definition_update)
        content.addWidget(self.stack, 1)
        base.addLayout(content, 1)
        self.scan_schedule = ScanSchedule(self)
        self._build_overview()
        self._build_tools()
        self._build_signal()
        self.patch_panel = PatchPanel(self)
        self._show_page(0)
        self._rebuild_cards()
        self._render(self.last)
        self.displayed_review = None
        self._refresh_review()
        self.saved_timer = QTimer(self, interval=1200)
        self.saved_timer.timeout.connect(self._refresh_review)
        self.saved_timer.start()
        self._set_tool_list()
        install_hover_descriptions(self)
        self.refresh = QTimer(self, interval=4 * 60 * 60 * 1000)
        self.refresh.timeout.connect(self._check_updates)
        self.refresh.start()
        QTimer.singleShot(1500, self._check_updates)
        self.auto_timer = QTimer(self, interval=1000)
        self.auto_timer.timeout.connect(self._auto_update_tick)
        QApplication.instance().installEventFilter(self)
        self._arm_auto_update()
        self.guard_timer = QTimer(self, interval=7000)
        self.guard_timer.timeout.connect(self._watch_miners)

    def _sidebar(self):
        side = QWidget()
        side.setAttribute(Qt.WidgetAttribute.WA_StyledBackground)
        side.setObjectName("MiniSidebar")
        # Reserve the standard width, but let Qt's font and layout metrics
        # expand the sidebar when the platform needs a wider wordmark.
        side.setMinimumWidth(207)
        side.setSizePolicy(QSizePolicy.Policy.Fixed, QSizePolicy.Policy.Expanding)
        layout = QVBoxLayout(side)
        layout.setContentsMargins(17, 25, 17, 19)
        layout.setSpacing(7)
        identity = QHBoxLayout()
        mark = card()
        mark.setFixedSize(38, 38)
        mark.setStyleSheet("QFrame#MiniCard {background:#163346;border:1px solid #31556b;border-radius:10px;}")
        mark_layout = QVBoxLayout(mark)
        mark_layout.setContentsMargins(7, 7, 7, 7)
        glyph = label()
        glyph.setPixmap(icon("shield").pixmap(22, 22))
        mark_layout.addWidget(glyph)
        identity.addWidget(mark)
        names = QVBoxLayout()
        names.setSpacing(1)
        names.addWidget(label("Angerona", "Brand"))
        names.addWidget(label("MINI SCANNER", "BrandSub"))
        identity.addLayout(names, 1)
        layout.addLayout(identity)
        layout.addSpacing(31)
        self.nav = []
        for index, (name, glyph) in enumerate((("Scan Center", "radar"), ("Tools && updates", "box"), ("Signal", "message"), ("Patch Preview", "shield"))):
            widget = button(name, glyph)
            widget.setObjectName("MiniNav")
            widget.setCheckable(True)
            widget.clicked.connect(lambda _checked=False, page=index: self._show_page(page))
            layout.addWidget(widget)
            self.nav.append(widget)
        layout.addStretch()
        if command := self._angerona_command():
            host = button("Open Angerona", "arrow")
            host.setObjectName("MiniNav")
            host.clicked.connect(lambda: self._open_angerona(command))
            layout.addWidget(host)
        foot = card()
        foot_layout = QVBoxLayout(foot)
        foot_layout.setContentsMargins(11, 10, 10, 10)
        foot_layout.setSpacing(4)
        foot_layout.addWidget(label("●  " + PLATFORM, "MiniCyan"))
        foot_layout.addWidget(label(f"Mini Scanner {VERSION}", "MiniMeta"))
        layout.addWidget(foot)
        return side

    @staticmethod
    def _angerona_command():
        if sys.platform == "darwin":
            for base in (Path("/Applications"), Path.home() / "Applications"):
                bundle = base / "Angerona.app"
                if bundle.is_dir():
                    return ["/usr/bin/open", str(bundle)]
        if command := shutil.which("angerona"):
            return [command]
        return None

    def _open_angerona(self, command):
        try:
            subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL)
        except OSError:
            self._activity("Angerona could not be opened")

    def _show_page(self, index):
        self.current_page = index
        self.stack.setCurrentIndex(index)
        if index == 3 and not self.patch_panel.built:
            self.patch_panel.start()
        for position, widget in enumerate(self.nav):
            widget.setChecked(position == index)

    def _page(self, title, subtitle, action=None):
        scroll = QScrollArea()
        scroll.setObjectName("MiniScroll")
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QScrollArea.Shape.NoFrame)
        page = QWidget()
        page.setObjectName("MiniPage")
        page.setAttribute(Qt.WidgetAttribute.WA_StyledBackground)
        scroll.setWidget(page)
        self.stack.addWidget(scroll)
        layout = QVBoxLayout(page)
        layout.setContentsMargins(27, 23, 27, 25)
        layout.setSpacing(15)
        header = QHBoxLayout()
        headings = QVBoxLayout()
        headings.setSpacing(3)
        headings.addWidget(label(title, "MiniPageTitle"))
        headings.addWidget(label(subtitle, "MiniMuted", wrap=True))
        header.addLayout(headings, 1)
        if action:
            header.addWidget(action, 0, Qt.AlignmentFlag.AlignTop)
        layout.addLayout(header)
        return layout

    def _build_overview(self):
        tools = button("Add tool / scan", "plus")
        tools.clicked.connect(self._add_pack)
        layout = self._page("Scan Center", "Endpoint scans for this device", tools)
        hero = card("MiniHero")
        hero.setMinimumHeight(238)
        hero_layout = QHBoxLayout(hero)
        hero_layout.setContentsMargins(23, 15, 14, 15)
        details = QVBoxLayout()
        details.setSpacing(7)
        details.setContentsMargins(0, 7, 0, 3)
        self.hero_eyebrow = label("●  LOCAL SCAN", "MiniCyan")
        details.addWidget(self.hero_eyebrow)
        self.hero_headline = label("Ready to scan", "HeroTitle", wrap=True)
        details.addWidget(self.hero_headline)
        self.hero_detail = label("Review mining, botnet and spyware indicators alongside local security settings.", "MiniMuted", wrap=True)
        self.hero_detail.setMaximumWidth(370)
        details.addWidget(self.hero_detail)
        details.addSpacing(7)
        actions = QHBoxLayout()
        self.go = button("Run Scan", "play", primary=True)
        self.go.clicked.connect(self._start_scan)
        actions.addWidget(self.go)
        self.cancel = button("Stop scan", "stop")
        self.cancel.clicked.connect(self.stop.set)
        self.cancel.hide()
        actions.addWidget(self.cancel)
        self.review_button = button("Review findings", "arrow")
        self.review_button.hide()
        self.review_button.clicked.connect(lambda: self._details())
        actions.addWidget(self.review_button)
        actions.addStretch()
        details.addLayout(actions)
        self.last_line = label("No scan this session", "MiniMeta")
        details.addWidget(self.last_line)
        details.addStretch()
        hero_layout.addLayout(details, 3)
        self.radar = Radar()
        describe(self.radar, "Overall scan progress across available scanners. Motion indicates activity, and the percentage tracks progress.")
        hero_layout.addWidget(self.radar, 2)
        trace_column = QVBoxLayout()
        trace_column.setSpacing(6)
        trace_column.addWidget(label("SCAN ACTIVITY", "MiniSmall"))
        self.trace = QPlainTextEdit()
        self.trace.setObjectName("ScanTrace")
        self.trace.setAccessibleName("Live scanner activity")
        describe(self.trace, "Read-only activity details from scanner stages and collectors.")
        self.trace.setReadOnly(True)
        self.trace.setLineWrapMode(QPlainTextEdit.LineWrapMode.WidgetWidth)
        self.trace.document().setMaximumBlockCount(100)
        self.trace.setMinimumWidth(172)
        self.trace.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)
        self.trace.setPlainText(
            "> Ready for local scan\n"
            "  Spyware indicators\n"
            "  Mining processes\n"
            "  Host security controls\n"
            "  Startup entries\n"
            "  Local listeners"
        )
        trace_column.addWidget(self.trace, 1)
        hero_layout.addLayout(trace_column, 3)
        layout.addWidget(hero)
        heading = QHBoxLayout()
        heading.addWidget(label("Scanner activity", "MiniSection"))
        heading.addStretch()
        self.scanner_count = label("", "MiniMeta")
        heading.addWidget(self.scanner_count)
        heading.addWidget(self.scan_schedule.button)
        layout.addLayout(heading)
        self.cards = QGridLayout()
        self.cards.setSpacing(9)
        self.cards.setColumnStretch(0, 1)
        self.cards.setColumnStretch(1, 1)
        layout.addLayout(self.cards)
        bottom = QHBoxLayout()
        self.activity = label("●  Ready", "MiniMeta")
        bottom.addWidget(self.activity, 1)
        history = button("View activity", "arrow")
        history.setObjectName("MiniReveal")
        history.clicked.connect(self._history)
        bottom.addWidget(history)
        layout.addLayout(bottom)
        layout.addStretch()

    def _rebuild_cards(self):
        while self.cards.count():
            self.cards.takeAt(0).widget().deleteLater()
        self.widgets = {}
        for index, scanner in enumerate(self.batch.scanners):
            widget = ScanCard(scanner)
            widget.opened.connect(self._details)
            self.cards.addWidget(widget, index // 2, index % 2)
            self.widgets[scanner.key] = widget

    def _render(self, values):
        if self.scanning:
            # Report new matches immediately, even during a lengthy full scan.
            # Only the completed run may count toward clearing a warning.
            alerts = {key: row for key, row in values.items()
                      if key in TRIPWIRE_KEYS and self.last.get(key) is not row
                      and row.result and any(f.tripwire for f in row.result.findings)}
            if alerts:
                self.watch.observe(alerts)
        self.last = values
        self.review_button.setVisible(any(row.result and row.result.findings for row in values.values()))
        for key, progress in values.items():
            self.widgets[key].display(progress)
            if self.scanning:
                self._trace_event(key, progress)
        supported = [progress for progress in values.values() if progress.state != "unavailable"]
        average = sum(progress.overall for progress in supported) / max(1, len(supported))
        complete = sum(progress.state in TERMINAL for progress in supported)
        active = sum(progress.state == "running" for progress in supported)
        self.radar.set_scan(average / 100, self.scanning, self.started)
        if self.scanning:
            self.scanner_count.setText(f"{active} running   ·   {complete}/{len(supported)} finished")
            self.hero_detail.setText(f"{complete} of {len(supported)} available scanners have returned a result.")
        else:
            self.scanner_count.setText(f"{len(supported)} available on {PLATFORM}")

    def _trace_event(self, key, progress):
        if progress.state in {"waiting", "unavailable"}:
            return
        bucket = progress.current // 25 if progress.current is not None else None
        entry = (progress.task, progress.state, bucket)
        if self.trace_seen.get(key) == entry:
            return
        self.trace_seen[key] = entry
        when = datetime.now().strftime("%H:%M:%S")
        name = self.widgets[key].scanner.name
        if progress.state == "running":
            suffix = f" · {progress.current}%" if progress.current is not None else ""
            line = f"{name} > {progress.task}{suffix}"
        else:
            line = f"{name} > {STATE_NAMES[progress.state]}"
        self.trace.appendPlainText(f"{when}  {line}")
        self.trace.verticalScrollBar().setValue(self.trace.verticalScrollBar().maximum())

    def _refresh_review(self):
        if self.scanning or self.updating and self.started:
            return
        try:
            stamp = (self.root / "latest-review.json").stat().st_mtime_ns
        except OSError:
            return
        if stamp == self.displayed_review:
            return
        self.displayed_review = stamp
        saved = load_review(self.root)
        if saved:
            previous, state, timestamp = saved
            # A 1.2.3 review must not hide newly available scanners.
            missing = tuple(item for item in BUILTINS if item.key not in state)
            if missing:
                state.update({item.key: Progress(item.key, task="Not in saved scan") for item in missing})
            self.batch.scanners = (*previous, *missing)
            self.started = True
            self._rebuild_cards()
            self._scan_complete((state, ""))
            self.last_line.setText("Last scan · " + datetime.fromtimestamp(timestamp).strftime("%b %d, %H:%M"))

    def _start_scan(self):
        if self.scanning:
            return
        if self.watch.cancel:
            self.watch.cancel.set()
        self.stop.clear()
        self.batch = ScanBatch(self.tools, self.stop)
        self._rebuild_cards()
        self.scanning = self.started = True
        self.scan_schedule.started()
        self.watch._render()
        self.trace_seen.clear()
        self.trace.setPlainText("> Starting local scanners")
        self.go.setEnabled(False)
        self.cancel.setEnabled(True)
        self.cancel.show()
        self.hero_headline.setText("Scan in progress")
        self._activity("Scan started")
        self._render(self.batch.progress.copy())
        self.workers.submit(self._scan_work, self.batch)

    def _scan_work(self, batch):
        try:
            state = batch.run(self.scan_event.emit)
            if not self.stop.is_set():
                write_json(self.root / "latest-summary.json", public_report(batch.scanners, state, finished=True))
                store_review(self.root, batch.scanners, state)
            self.scan_done.emit((state, ""))
        except Exception as exc:
            # Never strand the UI or the update/schedule timers in a busy state.
            self.scan_done.emit((dict(batch.progress), str(exc) or type(exc).__name__))

    def _scan_complete(self, outcome):
        state, error = outcome
        if self.scanning:
            for key, progress in state.items():
                self._trace_event(key, progress)
        live_scan = self.scanning
        self.scanning = False
        if live_scan:
            if not error and not self.stop.is_set():
                self.watch.observe(state)
            else:
                self.watch.warnings.interrupt()
        self.watch._render()
        self.go.setEnabled(True)
        self.cancel.hide()
        self._render(state)
        try:
            self.displayed_review = (self.root / "latest-review.json").stat().st_mtime_ns
        except OSError:
            pass
        self.last_line.setText("Last scan · " + datetime.now().strftime("%b %d, %H:%M"))
        relevant = [row for row in state.values() if row.state != "unavailable"]
        review = sum(row.state == "review" for row in relevant)
        limited = sum(not no_actions(row) and (row.state in {"limited", "error", "cancelled", "waiting"}
                      or bool(row.result and row.result.report.get("gaps"))) for row in relevant)
        title = ("Scan stopped" if self.stop.is_set() else "Findings to review" if review
                 else "Scan finished with gaps" if limited or error else "Scan complete")
        self.hero_headline.setText(title)
        self.hero_detail.setText((f"{review} scanner(s) flagged items   ·   {limited} with gaps or interruption"
                                  if review or limited else "The available checks have returned a result.")
                                 + (" · Scan or local report interrupted. See activity." if error else ""))
        self._activity(title + (" · " + error[:180] if error else ""))

    def _verification_result(self, result):
        progress = Progress("verification", result.state, 100, 100, result.message, result)
        self.watch.observe({"verification": progress})
        if not self.scanning and "verification" in self.widgets:
            self._render(dict(self.last, verification=progress))
        self._activity("Verification · " + result.message)

    def _details(self, key=None):
        if key:
            # Each scanner opens its own report menu; responses stay in the review.
            menu = ScannerDialog(self, self.widgets[key].scanner, self.last.get(key))
            menu.exec()
            if not menu.review_requested:
                return
        records = []
        for identifier, progress in self.last.items():
            if (key is None or identifier == key) and progress.result:
                records.extend((identifier, self.widgets[identifier].scanner.name, finding)
                               for finding in progress.result.findings)
        title = self.widgets[key].scanner.name if key else "Review findings"
        dialog = ReviewDialog(self, title, records)
        if key and not records:
            dialog.status.setText(self.last[key].task)
        dialog.exec()

    def _watch_miners(self):
        if self.guard_busy or not self.guarded:
            return
        self.guard_busy = True
        self.workers.submit(self._guard_work, frozenset(self.guarded))

    def _guard_work(self, fingerprints):
        try:
            username = psutil.Process().username()
            processes, _ = process_data(self.guard_stop)
            visible = set()
            remaining = 256 * 1024 * 1024
            for item in processes:
                if self.guard_stop.is_set():
                    return
                path = item["exe"]
                identity = (item["pid"], item["create_time"], path)
                if not path or item["username"] != username:
                    continue
                if identity in self.last_guard_checks:
                    visible.add(identity)
                    continue
                try:
                    size = Path(path).stat().st_size
                    if size > 96 * 1024 * 1024:
                        visible.add(identity)
                        continue
                    if size > remaining:
                        continue
                    remaining -= size
                    fingerprint = sha256_file(Path(path), size)
                    if fingerprint in fingerprints and not self.guard_stop.is_set():
                        stop_miner(item, expected_hash=fingerprint)
                        self.guard_event.emit(f"Blocked a restarted executable · PID {item['pid']}")
                    visible.add(identity)
                except (OSError, ValueError, psutil.Error):
                    continue
            # A newly approved fingerprint invalidates the previous checks.
            if fingerprints == self.guarded:
                self.last_guard_checks = visible
        except Cancelled:
            return
        finally:
            self.guard_busy = False

    def _activity(self, text):
        self.activity.setText("●  " + text)
        self.log_entries.append(f"{datetime.now():%H:%M:%S}    {text}")

    def _history(self):
        dialog = QDialog(self)
        dialog.setWindowTitle("Activity")
        dialog.resize(540, 350)
        layout = QVBoxLayout(dialog)
        layout.addWidget(label("Activity", "MiniSection"))
        log = QPlainTextEdit("\n".join(self.log_entries) or "No activity this session.")
        log.setReadOnly(True)
        describe(log, "Recent scanner, update, and response events for this app session.")
        layout.addWidget(log)
        dialog.exec()

    def _build_tools(self):
        add = button("Add tool / scan", "plus", primary=True)
        add.clicked.connect(self._add_pack)
        layout = self._page("Tools & updates", "Manage local scanner packs and check their GitHub releases.", add)
        toolbar = QHBoxLayout()
        self.check = button("Check for updates", "update")
        self.check.clicked.connect(self._check_updates)
        toolbar.addWidget(self.check)
        self.remove = button("Remove selected pack")
        self.remove.clicked.connect(self._remove_pack)
        self.remove.setEnabled(False)
        toolbar.addWidget(self.remove)
        self.release = button("Open selected release", "arrow")
        self.release.clicked.connect(self._open_release)
        self.release.setEnabled(False)
        toolbar.addWidget(self.release)
        cleanup = button("Clean temporary files")
        cleanup.clicked.connect(self._clean_storage)
        toolbar.addStretch()
        layout.addLayout(toolbar)
        options = QHBoxLayout()
        sources = button("Scan inputs", "box")
        describe(sources, "Choose a dependency lockfile for OSV-Scanner or an exported Windows log for Hayabusa.")
        sources.clicked.connect(self._scan_inputs)
        options.addWidget(sources)
        options.addWidget(cleanup)
        self.restart_button = button("Restart to update", "update")
        describe(self.restart_button, "Close Mini Scanner, install the verified GitHub update and reopen.")
        self.restart_button.clicked.connect(self._restart_update)
        self.restart_button.setVisible(bool(self.app_updates.read_ready()))
        options.addWidget(self.restart_button)
        self.auto_install = QCheckBox("Install updates automatically")
        describe(self.auto_install, "When a verified Mini Scanner update is ready and the app is idle, restart to install it. "
                 "Off: the update installs when you close Mini Scanner.")
        self.auto_install.setChecked(self._automatic_updates())
        self.auto_install.toggled.connect(self._set_automatic_updates)
        options.addStretch()
        layout.addLayout(options)
        layout.addWidget(self.auto_install)
        self.definition_history = QPlainTextEdit()
        self.definition_history.setReadOnly(True)
        self.definition_history.setAccessibleName("Definition update notifications")
        self.definition_history.document().setMaximumBlockCount(48)
        self.definition_history.setMaximumHeight(102)
        self.definition_history.setPlaceholderText("Botnet definition updates will appear here.")
        layout.addWidget(self.definition_history)
        self.tool_list = QListWidget()
        self.tool_list.setMouseTracking(True)
        describe(self.tool_list, "Click a tool anywhere in its row to open release and installation details.")
        self.tool_list.setCursor(Qt.CursorShape.PointingHandCursor)
        self.tool_list.currentRowChanged.connect(self._tool_selected)
        self.tool_list.itemClicked.connect(self._tool_details)
        self.tool_list.itemActivated.connect(self._tool_details)
        self.tool_dialog = None
        self.tool_metadata = {}
        layout.addWidget(self.tool_list, 1)
        self.tool_summary = label("Automatic checks run at launch and every four hours while the app is open.", "MiniMuted", wrap=True)
        layout.addWidget(self.tool_summary)
        try:
            outcome = read_json(self.app_updates.root / "result.json", 8192)
            if outcome.get("status") == "failed":
                self.tool_summary.setText(outcome.get("message", "The previous update could not install."))
            elif outcome.get("version") == VERSION:
                self.tool_summary.setText(f"Mini Scanner updated to {VERSION}.")
        except (OSError, ValueError, AttributeError):
            pass

    def _scan_inputs(self):
        dialog = QDialog(self)
        dialog.setWindowTitle("Scan inputs")
        dialog.resize(680, 260)
        layout = QVBoxLayout(dialog)
        layout.addWidget(label("Scan inputs", "MiniSection"))
        layout.addWidget(label("OSV sends package names and versions to OSV.dev. Hayabusa processes the selected log locally.",
                               "MiniMuted", wrap=True))
        selected = inputs(self.root)
        fields = {}
        for key, title in INPUT_LABELS.items():
            row = QHBoxLayout()
            row.addWidget(label(title))
            field = QLineEdit(selected.get(key, ""))
            field.setReadOnly(True)
            describe(field, f"Current {title.lower()}; the file is read only during a scan.")
            fields[key] = field
            row.addWidget(field, 1)
            browse = button("Browse")
            browse.clicked.connect(lambda _checked=False, kind=key: pick(kind))
            row.addWidget(browse)
            clear = button("Clear")
            clear.clicked.connect(field.clear)
            row.addWidget(clear)
            layout.addLayout(row)

        def pick(key):
            pattern = "Windows event log (*.evtx)" if key == "hayabusa" else "Dependency lockfiles (*)"
            path, _ = QFileDialog.getOpenFileName(dialog, INPUT_LABELS[key], fields[key].text(), pattern)
            if path:
                try:
                    fields[key].setText(str(select_input(key, path)))
                except (OSError, ValueError) as exc:
                    QMessageBox.warning(dialog, INPUT_LABELS[key], str(exc))

        save = button("Save inputs", primary=True)
        save.clicked.connect(dialog.accept)
        layout.addWidget(save)
        if dialog.exec() == QDialog.DialogCode.Accepted:
            try:
                write_json(self.root / "scan-inputs.json", {key: field.text() for key, field in fields.items() if field.text()})
            except OSError:
                self.tool_summary.setText("Could not save scan inputs. The previous selection is still in use.")

    def _restart_update(self):
        if self._auto_update_busy():
            self.tool_summary.setText("Finish active work and clear any message draft before restarting.")
            return
        self.restart_for_update = True
        self.close()

    def _automatic_updates(self):
        try:
            return read_json(self.root / "update-settings.json", 1024).get("automatic") is not False
        except (OSError, ValueError, AttributeError):
            return True

    def _set_automatic_updates(self, enabled):
        try:
            write_json(self.root / "update-settings.json", {"automatic": bool(enabled)})
        except OSError:
            self._arm_auto_update()
            self.tool_summary.setText("Could not save the update preference. This change applies to this session only.")
            return
        self._arm_auto_update()

    def eventFilter(self, watched, event):
        if event.type() in USER_INPUT:
            self.last_input = time.monotonic()
        return super().eventFilter(watched, event)

    def _arm_auto_update(self):
        """Start or stop the automatic restart for a verified, staged update."""
        previous = self.auto_record
        self.auto_record = self.app_updates.automatic() if self.auto_install.isChecked() else None
        if self.auto_record:
            if previous != self.auto_record:
                self.auto_deadline = None
            self.auto_timer.start()
        else:
            self.auto_timer.stop()
            if self.auto_deadline is not None:
                self.tool_summary.setText("The verified update installs when Mini Scanner closes.")
            self.auto_deadline = None

    def _auto_update_busy(self):
        return bool(self.scanning or self.watch.pending or self.updating or self.guard_busy
                    or self.patch_panel.busy_install or self.patch_panel.future
                    or QApplication.activeModalWidget() or QApplication.activePopupWidget()
                    or self.compose.toPlainText().strip())

    def _auto_update_tick(self):
        if not self.auto_record:
            return
        now = time.monotonic()
        build = self.auto_record["version"]
        if self._auto_update_busy() or now - self.last_input < AUTO_IDLE:
            if self.auto_deadline is not None:
                self.auto_deadline = None
                text = f"Update {build} is ready · restarts to install when Mini Scanner is idle"
                self.tool_summary.setText(text)
                self.activity.setText("●  " + text)
            return
        if self.auto_deadline is None:
            self.auto_deadline = now + AUTO_COUNTDOWN
            self._activity(f"Update {build} verified · restarting to install")
        remaining = math.ceil(self.auto_deadline - now)
        if remaining > 0:
            text = f"Update {build} verified · restarting to install in {remaining} s · click or press a key to postpone"
            self.tool_summary.setText(text)
            self.activity.setText("●  " + text)
            return
        self.auto_timer.stop()
        self.auto_deadline = None
        record = self.app_updates.automatic()
        if not record or record != self.auto_record:
            self._arm_auto_update()
            return
        try:
            self.app_updates.mark_automatic(record)
        except OSError:
            self.auto_record = None
            self.tool_summary.setText("Could not save the restart request. Update deferred until exit.")
            return
        self.restart_for_update = True
        self.close()

    def _clean_storage(self):
        count, failures = cleanup_temporary(self.root)
        self.log_entries.clear()
        self.definition_history.clear()
        if not self.scanning:
            self.trace_seen.clear()
            self.trace.clear()
        self.tool_summary.setText(f"Removed {count} stale temporary item(s) and cleared session activity."
                                  + (f" {failures} item(s) could not be cleaned." if failures else ""))
        self.activity.setText("●  Temporary cleanup complete")

    def _add_pack(self):
        if self.updating:
            self._show_page(1)
            QMessageBox.information(self, "Tools & updates", "Wait for the active update check to finish.")
            return
        form = AddToolDialog(self)
        if form.exec() != QDialog.DialogCode.Accepted or not form.selection:
            return
        key, repo, _, assets = form.selection
        self._show_page(1)
        if key == "pack":
            self._begin_update(self._check_one, repo, True, assets[0])
        else:
            self._begin_update(self._check_advanced, key, assets)

    def _check_updates(self):
        if not self.updating and not self.guard_stop.is_set():
            self._begin_update(self._all_updates)

    def _begin_update(self, action, *args):
        self.updating = True
        self.update_stop.clear()
        self.check.setEnabled(False)
        self._tool_selected(self.tool_list.currentRow())

        def work():
            try:
                action(*args)
            except Exception as exc:
                if not self.update_stop.is_set():
                    self.guard_event.emit(f"Update check interrupted · {str(exc)[:180]}")
            finally:
                self.update_done.emit()

        self.workers.submit(work)

    def _definition_notice(self, text):
        self.definition_history.appendPlainText(datetime.now().strftime("%H:%M:%S  ") + text)
        self._activity(text)

    def _definition_update(self, key, stage, count):
        if key == "summary":
            text = f"{count:,} active · {stage}"
            self._definition_notice(text)
            self.definition_status.setText("Definitions · " + text)
            return
        name = intelligence.SOURCES[key][0]
        message = {
            "retrieving": "Retrieving indicator list…",
            "validating": f"Validating {count:,} indicators…",
            "updating": f"Updating definitions · {count:,} new",
            "installing": f"Installing {count:,} indicators…",
            "installed": f"Installed · {count:,} active",
            "unchanged": f"Up to date · {count:,} active",
            "failed": "Could not update indicator list",
            "expired": "Rejected list outside the allowed date range",
        }[stage]
        text = f"{name} · {message}"
        self._definition_notice(text)
        self.definition_status.setText("Definitions · " + text)

    def _update_definitions(self):
        rejected = set()

        def notify(key, stage, count):
            if stage == "expired":
                rejected.add(key)
            self.definitions_event.emit(key, stage, count)

        refreshed = intelligence.refresh(self.root, self.update_stop, notify)
        if self.update_stop.is_set():
            return
        data = intelligence.load(self.root)
        labels = []
        for key, status in data.sources.items():
            source = intelligence.SOURCES[key][0]
            if type(status) is int:
                labels.append(source + (" current" if key in refreshed else " cached"))
            elif key in rejected:
                labels.append(f"{source} outdated")
            else:
                labels.append(f"{source} {status}")
        self.definitions_event.emit("summary", " · ".join(labels), len(data.addresses))

    def _all_updates(self):
        jobs = [(ZERO_REPO, False), *((item["repo"], False) for _, item in self.tools.packs())]
        with ThreadPoolExecutor(max_workers=min(len(jobs) + 3, 6)) as pool:
            checks = [pool.submit(self._update_definitions)]
            checks += [pool.submit(self._check_one, repo, add) for repo, add in jobs]
            checks += [pool.submit(self._check_advanced, key) for key in CURATED if self.advanced.get(key)]
            checks.append(pool.submit(self._check_app))
            for outcome in checks:
                outcome.result()
        self._supply_requirements()

    def _supply_requirements(self):
        """Install what a scanner lacks and Mini Scanner can provide itself: a managed scanner
        whose files are missing or changed, and ClamAV's signature database."""
        for key in (*CURATED, "clam"):
            if self.update_stop.is_set():
                return
            try:
                requirements.supply(key, self.root, self.update_event.emit, self.update_stop, run=command)
            except Cancelled:
                return
            except (OSError, ValueError, KeyError, TypeError, RuntimeError) as exc:
                name = "ClamAV" if key == "clam" else CURATED[key][0]
                self.update_event.emit(Update(key, name, "failed", f"Could not install what {name} needs · {exc}"[:300]))

    def _check_app(self):
        try:
            self.app_updates.check(self.update_event.emit, self.update_stop)
        except Cancelled:
            return
        except (OSError, ValueError, KeyError, TypeError, RuntimeError, http.client.HTTPException) as exc:
            self.update_event.emit(Update("app", "Mini Scanner", "failed", f"Desktop update failed · {exc}"))

    def _check_advanced(self, key, assets=None):
        try:
            self.advanced.check(key, self.update_event.emit, self.update_stop, assets=assets, run=command)
        except Cancelled:
            return
        except (OSError, ValueError, KeyError, TypeError, RuntimeError) as exc:
            self.update_event.emit(Update(key, CURATED[key][0], "failed", str(exc)))

    def _check_one(self, repo, add, preview=None):
        if self.update_stop.is_set():
            return
        zero = repo.casefold() == ZERO_REPO.casefold()
        key = "zero" if zero else pack_id(repo)
        try:
            self.tools.check(repo, self.update_event.emit, add=add, stop=self.update_stop, preview=preview,
                             probe_zero=lambda path, tag: describe_zero(path, tag, self.update_stop, root=self.root))
        except Cancelled:
            return
        except (OSError, ValueError, KeyError, TypeError) as exc:
            self.update_event.emit(Update(key, "Zero Breach" if zero else repo, "failed", str(exc)))

    def _update_result(self, item):
        self.updates[item.key] = item
        if item.key == "clam" and item.state in {"installing", "installed", "failed"}:
            stage = {"installing": "Retrieving and verifying signatures…",
                     "installed": "Signature database installed",
                     "failed": "Could not install signatures"}[item.state]
            self._definition_notice("ClamAV · " + stage)
        if item.state == "found":
            self._activity(f"{item.name} · {item.message}")
        if item.state == "ready" and item.key == "app":
            self.restart_button.show()
        if item.state in {"installed", "ready"}:
            self.tool_summary.setText(f"{item.name} · {item.message}")
        elif item.state == "failed":
            self.tool_summary.setText(f"{item.name} · {item.message[:180]}")
        if item.key in self.tool_metadata and item.state != "installed":
            # A status change does not invalidate the installed-tool inventory.
            for index, key in enumerate(self.tool_keys):
                if key == item.key or (item.key == "app" and key in BUNDLED):
                    self._set_tool_row(index, self.tool_metadata[key][0], "")
            self._tool_selected(self.tool_list.currentRow())
        else:
            self._set_tool_list()

    def _updates_complete(self):
        self.updating = False
        self.check.setEnabled(True)
        self._set_tool_list()
        self._arm_auto_update()
        if not self.started:
            self.batch = ScanBatch(self.tools, self.stop)
            self._rebuild_cards()
            self._render(self.batch.progress.copy())

    def _set_tool_list(self):
        existing = self.tool_list.currentRow()
        selected = self.tool_keys[existing] if hasattr(self, "tool_keys") and 0 <= existing < len(self.tool_keys) else ""
        rows = {
            "zero": ("Zero Breach", "GitHub-managed engine"),
            "app": ("Mini Scanner", f"Companion release · {VERSION}"),
            **{item.key: (item.name, "Bundled with Mini Scanner") for item in BUILTINS if item.key in BUNDLED},
            "defender": ("Microsoft Defender", "Updated by Windows Security"),
            **{key: (name, "Installed · " + ", ".join(entry["versions"]))
               for key, (name, _) in CURATED.items() if (entry := self.advanced.get(key)) is not None},
            **({"clam": ("ClamAV", "Installed · updated by ClamAV updater")} if locate_clam(self.root) else {}),
            **{key: (item["name"], item["tag"]) for key, item in self.tools.packs()},
        }
        self.tool_list.clear()
        self.tool_keys = []
        self.tool_metadata = {}
        for key in dict.fromkeys((*rows, *self.updates)):
            self.tool_keys.append(key)
            self.tool_list.addItem("")
            self._set_tool_row(len(self.tool_keys) - 1, *rows.get(key, ("GitHub scanner pack", "")))
        if selected in self.tool_keys:
            self.tool_list.setCurrentRow(self.tool_keys.index(selected))
        self._tool_selected(self.tool_list.currentRow())

    def _set_tool_row(self, index, name, detail):
        key = self.tool_keys[index]
        item = self.updates.get(key)
        if key in BUNDLED and "app" in self.updates:
            item = self.updates["app"]
        if item:
            detail = item.message
            if item.download is not None:
                detail += f"  ·  Download {item.download}%"
            if item.install is not None:
                detail += f"  ·  Install {item.install}%"
            if key == item.key:
                name = item.name
        self.tool_metadata[key] = (name, detail, item.link if item else "")
        row = self.tool_list.item(index)
        row.setText(f"{name}\n{detail[:235]}")
        row.setToolTip(tooltip_text(f"{name}\n{detail}"))

    def _tool_details(self, selected):
        index = self.tool_list.row(selected)
        if not 0 <= index < len(self.tool_keys):
            return
        if self.tool_dialog is not None and self.tool_dialog.isVisible():
            self.tool_dialog.raise_()
            return
        key = self.tool_keys[index]
        name, status, release = self.tool_metadata[key]
        self.tool_dialog = QDialog(self)
        self.tool_dialog.setWindowTitle(name)
        self.tool_dialog.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose)
        self.tool_dialog.destroyed.connect(lambda: setattr(self, "tool_dialog", None))
        self.tool_dialog.resize(580, 340)
        self.tool_dialog.setModal(True)
        layout = QVBoxLayout(self.tool_dialog)
        layout.setContentsMargins(15, 15, 15, 15)
        layout.addWidget(label(name, "MiniSection"))
        scanner = next((item for item in self.batch.scanners if item.key == key), None)
        if scanner is not None or key in TOOL_DETAILS:
            layout.addWidget(label(TOOL_DETAILS.get(key, scanner.detail if scanner else ""), "MiniMuted", wrap=True))
        if key != "app":
            status += "\n\n" + requirements.describe(requirements.needs(key, self.root, tools=self.tools))
        text = QPlainTextEdit(status)
        text.setReadOnly(True)
        describe(text, "The tool’s installed version or update status, and what it needs to run.")
        layout.addWidget(text, 1)
        actions = QHBoxLayout()
        if release:
            open_release = button("View release")
            open_release.clicked.connect(lambda: QDesktopServices.openUrl(QUrl(release)))
            actions.addWidget(open_release)
        actions.addStretch()
        close = button("Close")
        close.clicked.connect(self.tool_dialog.accept)
        actions.addWidget(close)
        layout.addLayout(actions)
        self.tool_dialog.open()

    def _tool_selected(self, index):
        key = self.tool_keys[index] if hasattr(self, "tool_keys") and 0 <= index < len(self.tool_keys) else ""
        item = self.updates.get(key)
        if key in BUNDLED:
            item = self.updates.get("app")
        self.release.setEnabled(bool(item and item.link))
        self.remove.setEnabled(not self.updating and (
            key.startswith("pack-") and key in self.tools.installed() or key in CURATED and self.advanced.get(key) is not None))

    def _open_release(self):
        index = self.tool_list.currentRow()
        if not 0 <= index < len(self.tool_keys):
            return
        key = self.tool_keys[index]
        item = self.updates.get("app" if key in BUNDLED else key)
        if item and item.link:
            QDesktopServices.openUrl(QUrl(item.link))

    def _remove_pack(self):
        key = self.tool_keys[self.tool_list.currentRow()]
        try:
            if key in CURATED:
                self.advanced.remove(key)
            else:
                self.tools.remove(key)
            self.updates.pop(key, None)
            self._updates_complete()
        except (OSError, ValueError) as exc:
            QMessageBox.warning(self, "Remove scanner pack", str(exc))

    def _build_signal(self):
        layout = self._page("Signal", "Send and receive messages through a linked signal-cli account.")
        panel = card()
        form = QGridLayout(panel)
        form.setContentsMargins(16, 14, 16, 14)
        form.setHorizontalSpacing(10)
        form.setVerticalSpacing(8)
        self.cli = QLineEdit(executable())
        self.cli.setPlaceholderText("/path/to/signal-cli")
        self.cli.setAccessibleName("Signal executable")
        describe(self.cli, "Path to the installed signal-cli executable.")
        self.account = QLineEdit()
        self.account.setPlaceholderText("e.g. +15551234567")
        self.account.setAccessibleName("Linked Signal account")
        describe(self.account, "Phone number linked to this signal-cli installation, including the country code.")
        locate = button("Browse")
        locate.clicked.connect(self._browse_signal)
        self.connect_button = button("Connect", "message", primary=True)
        self.connect_button.clicked.connect(self._link_signal)
        self.signal_status = label("Disconnected", "MiniMeta")
        form.addWidget(label("signal-cli executable", "MiniMuted"), 0, 0)
        form.addWidget(self.cli, 0, 1)
        form.addWidget(locate, 0, 2)
        form.addWidget(label("Linked account", "MiniMuted"), 1, 0)
        form.addWidget(self.account, 1, 1)
        form.addWidget(self.connect_button, 1, 2)
        form.addWidget(self.signal_status, 2, 0, 1, 3)
        layout.addWidget(panel)
        layout.addWidget(label("Session messages", "MiniSection"))
        self.inbox = QPlainTextEdit()
        self.inbox.setReadOnly(True)
        describe(self.inbox, "Messages received and sent during the current connected Signal session.")
        self.inbox.setPlaceholderText("Messages appear here after you connect.")
        layout.addWidget(self.inbox, 1)
        self.recipient = QLineEdit()
        self.recipient.setPlaceholderText("Recipient in international format")
        self.recipient.setAccessibleName("Signal recipient")
        describe(self.recipient, "Recipient’s Signal phone number, including the country code.")
        layout.addWidget(self.recipient)
        self.compose = QPlainTextEdit()
        self.compose.setPlaceholderText("Write a message")
        describe(self.compose, "Type your Signal message here, or insert a scan summary to review before sending.")
        self.compose.setMaximumHeight(105)
        layout.addWidget(self.compose)
        row = QHBoxLayout()
        summary = button("Insert last scan summary")
        summary.clicked.connect(self._compose_summary)
        row.addWidget(summary)
        row.addStretch()
        self.send = button("Send message", "arrow", primary=True)
        self.send.setEnabled(False)
        self.send.clicked.connect(self._send_message)
        row.addWidget(self.send)
        layout.addLayout(row)
        self.bridge.status.connect(self._signal_changed)
        self.bridge.message.connect(self._display_message)
        self.bridge.sent.connect(lambda message: self.compose.clear() if self.compose.toPlainText() == message else None)

    def _browse_signal(self):
        filename, _ = QFileDialog.getOpenFileName(self, "Choose signal-cli executable")
        if filename:
            self.cli.setText(filename)

    def _link_signal(self):
        if self.bridge.running:
            self.bridge.disconnect()
        else:
            try:
                self.bridge.connect_account(self.cli.text().strip(), self.account.text().strip())
                self.connect_button.setEnabled(False)
            except ValueError as exc:
                self.signal_status.setText(str(exc))

    def _signal_changed(self, message, connected):
        self.signal_status.setText(message)
        self.connect_button.setEnabled(not message.startswith("Connecting"))
        self.connect_button.setText("Disconnect" if connected else "Connect")
        describe(self.connect_button, "Close the current Signal connection." if connected else "Connect the linked Signal account on this device.")
        self.send.setEnabled(connected)

    def _display_message(self, source, message):
        self.messages.append(f"{datetime.now():%H:%M} · {source}\n{message}")
        self.inbox.setPlainText("\n\n".join(self.messages))
        self.inbox.verticalScrollBar().setValue(self.inbox.verticalScrollBar().maximum())

    def _compose_summary(self):
        if self.scanning or not self.started:
            self.signal_status.setText("Complete a scan before inserting a summary.")
            return
        report = public_report(self.batch.scanners, self.last, finished=True)
        names = {scanner.key: scanner.name for scanner in self.batch.scanners}
        rows = "\n".join(f"{names[row['id']]} · {STATE_NAMES[row['state']]} · {row['findings']} to review"
                          for row in report["scanners"])
        self.compose.setPlainText("Angerona Mini Scanner results\n" + rows)

    def _send_message(self):
        try:
            self.bridge.send(self.recipient.text().strip(), self.compose.toPlainText().strip())
        except ValueError as exc:
            self.signal_status.setText(str(exc))

    def closeEvent(self, event):
        if self.patch_panel.busy_install:
            self.patch_panel.status.setText("Wait for the approved patch operation to finish before closing.")
            self._show_page(3)
            event.ignore()
            return
        # Prepare the detached helper before tearing down the running app. A
        # failed restart must leave the current session and its work available.
        try:
            scheduled = self.app_updates.schedule(restart=self.restart_for_update)
            if self.restart_for_update and not scheduled:
                raise ValueError("The staged update is no longer available.")
        except (OSError, ValueError, KeyError, RuntimeError, psutil.Error) as exc:
            message = f"Update deferred · {str(exc)[:220]}"
            try:
                write_json(self.root / "app-updates/result.json", {"status": "failed", "message": message})
            except OSError:
                pass
            if self.restart_for_update:
                self.auto_timer.stop()
                self.auto_record = self.auto_deadline = None
                self.restart_for_update = False
                self.tool_summary.setText(message)
                self._activity(message)
                event.ignore()
                return
        self.scan_schedule.timer.stop()
        self.auto_timer.stop()
        self.refresh.stop()
        self.saved_timer.stop()
        self.stop.set()
        self.patch_panel.stop.set()
        self.update_stop.set()
        self.guard_stop.set()
        self.watch.shutdown()
        self.guard_timer.stop()
        self.bridge.disconnect()
        self.workers.shutdown(wait=False, cancel_futures=True)
        event.accept()


def launch(*, verification_root=None):
    app = QApplication(sys.argv)
    app.setApplicationName("Angerona Mini Scanner")
    app.setOrganizationName("Angerona")
    app.setStyle("Fusion")
    app.setStyleSheet(stylesheet())
    root = verification_root if verification_root is not None else data_dir()
    lock = QLockFile(str(root / "desktop.lock"))
    lock.setStaleLockTime(0)
    if not lock.tryLock(0):
        QMessageBox.information(None, "Angerona Mini Scanner", "Mini Scanner is already open.")
        return 0
    window = MiniWindow(root)
    window.show()
    if verification_root is not None:
        QTimer.singleShot(0, app.quit)
    return app.exec()
