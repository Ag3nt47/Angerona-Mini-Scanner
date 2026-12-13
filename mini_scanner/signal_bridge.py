"""Opt-in Signal transport over a local signal-cli stdio connection."""
from __future__ import annotations

import json
from pathlib import Path
import re
import shutil

from PySide6.QtCore import QObject, QProcess, QTimer, Signal

PHONE = re.compile(r"\+[1-9]\d{7,14}")
JSON_LIMIT = 512 * 1024


def executable():
    candidates = (shutil.which("signal-cli"), Path.home() / ".local/bin/signal-cli",
                  Path("/opt/homebrew/bin/signal-cli"), Path("/usr/local/bin/signal-cli"))
    return next((str(path) for path in candidates if path and Path(path).is_file()), "")


class SignalBridge(QObject):
    status = Signal(str, bool)
    message = Signal(str, str)
    sent = Signal(str)

    def __init__(self, parent=None):
        super().__init__(parent)
        self.process = QProcess(self)
        self.process.setStandardErrorFile(QProcess.nullDevice())
        self.process.readyReadStandardOutput.connect(self._read)
        self.process.errorOccurred.connect(self._error)
        self.process.finished.connect(self._finished)
        self.process.started.connect(self._started)
        self.running = False
        self.intentional = False
        self.buffer = bytearray()
        self.outgoing = {}
        self.sequence = 1
        self.timer = QTimer(self, singleShot=True, interval=25_000)
        self.timer.timeout.connect(self._connection_timeout)

    def connect_account(self, path, number):
        if self.process.state() != QProcess.ProcessState.NotRunning:
            raise ValueError("Disconnect the current Signal session first.")
        if not PHONE.fullmatch(number):
            raise ValueError("Enter the linked Signal account in international format.")
        file = Path(path).expanduser()
        if not file.is_absolute() or not file.is_file():
            raise ValueError("Select a local signal-cli executable.")
        self.buffer.clear()
        self.intentional = False
        self.status.emit("Connecting to Signal…", False)
        self.process.start(str(file), ["-a", number, "jsonRpc", "--receive-mode=manual", "--ignore-attachments"])
        self.timer.start()

    def _started(self):
        self._request("subscribeReceive", {}, "connect")

    def _request(self, method, data, ticket):
        sequence = self.sequence
        self.sequence += 1
        command = {"jsonrpc": "2.0", "id": sequence, "method": method, "params": data}
        if self.process.write(json.dumps(command).encode() + b"\n") < 0:
            raise ValueError("Signal could not accept the request.")
        self.outgoing[sequence] = ticket
        if ticket != "connect":
            QTimer.singleShot(30_000, lambda: self._expire(sequence))

    def _expire(self, sequence):
        if self.outgoing.pop(sequence, None) is not None:
            self.status.emit("Signal did not confirm delivery. Check the recipient before retrying.", self.running)

    def send(self, number, message):
        if not self.running or not PHONE.fullmatch(number) or not 1 <= len(message) <= 4000:
            raise ValueError("Connect Signal and enter a valid recipient and message up to 4,000 characters.")
        if len(self.outgoing) >= 8:
            raise ValueError("Wait for pending Signal messages to finish.")
        self._request("send", {"recipient": [number], "message": message}, (number, message))

    def _read(self):
        self.buffer.extend(bytes(self.process.readAllStandardOutput()))
        while (index := self.buffer.find(b"\n")) >= 0:
            raw = bytes(self.buffer[:index])
            del self.buffer[:index + 1]
            if len(raw) > JSON_LIMIT:
                continue
            try:
                self._handle(json.loads(raw))
            except (ValueError, AttributeError, TypeError):
                continue
        if len(self.buffer) > JSON_LIMIT:
            self.buffer.clear()
            self._connection_timeout()

    def _handle(self, doc):
        ticket = self.outgoing.pop(doc.get("id"), None)
        if ticket == "connect":
            self.timer.stop()
            self.running = "result" in doc and "error" not in doc
            if self.running:
                self.status.emit("Connected to Signal", True)
            else:
                self.status.emit("Signal rejected the connection. Check the linked account.", False)
                self.process.kill()
        elif ticket:
            result = doc.get("result")
            deliveries = result.get("results", []) if isinstance(result, dict) else []
            delivered = any(isinstance(row, dict) and row.get("type") == "SUCCESS" for row in deliveries)
            if "error" in doc or not delivered:
                self.status.emit("Signal did not confirm delivery.", self.running)
            else:
                self.message.emit("To " + ticket[0], ticket[1])
                self.sent.emit(ticket[1])
        if doc.get("method") == "receive":
            params = doc.get("params") or {}
            envelope = params.get("result", params).get("envelope") or {}
            message = (envelope.get("dataMessage") or {}).get("message")
            source = envelope.get("sourceNumber") or envelope.get("sourceUuid") or "Signal contact"
            if isinstance(message, str) and message:
                self.message.emit(str(source)[:60], message[:4000])

    def _connection_timeout(self):
        self.status.emit("Signal connection timed out or returned unsupported output.", False)
        self.process.kill()

    def _error(self, _error):
        if self.process.state() == QProcess.ProcessState.NotRunning and not self.intentional:
            self.timer.stop()
            self.status.emit("Signal could not start. Check the executable and account.", False)

    def _finished(self, *_):
        self.timer.stop()
        self.outgoing.clear()
        self.running = False
        self.status.emit("Disconnected" if self.intentional else
                         "Signal stopped. Check your linked account and signal-cli setup.", False)

    def disconnect(self):
        self.intentional = True
        self.timer.stop()
        if self.process.state() != QProcess.ProcessState.NotRunning:
            self.process.terminate()
            if not self.process.waitForFinished(700):
                self.process.kill()
                self.process.waitForFinished(700)
