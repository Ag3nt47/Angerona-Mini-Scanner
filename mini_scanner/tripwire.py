"""Persistent local warnings, independent of saved scan reports or response authority."""
from __future__ import annotations

import time

from .intelligence import SOURCES
from .scans import TRIPWIRE_KEYS
from .storage import read_json, write_json

CHECK_SECONDS = 300
REMINDER_SECONDS = 900
CLEAR_SECONDS = 60


class Warnings:
    """Persist only scanner IDs and required source IDs, never raw findings."""

    def __init__(self, root):
        self.path = root / "tripwire.json"
        self.enabled = False
        self.pending = {}
        self._clear_since = {}
        self.problem = ""
        try:
            data = read_json(self.path, 4096)
            if (type(data) is not dict or data.get("schema") != 1 or type(data.get("enabled")) is not bool
                    or type(data.get("pending")) is not dict):
                raise ValueError
            for key, required in data["pending"].items():
                if (key not in TRIPWIRE_KEYS or type(required) is not list
                        or any(name not in SOURCES for name in required)):
                    raise ValueError
            self.enabled = data["enabled"]
            self.pending = data["pending"]
        except FileNotFoundError:
            pass
        except (OSError, ValueError, TypeError, RecursionError):
            self.problem = "Warning history unreadable. Run a fresh check."

    def save(self):
        try:
            write_json(self.path, {"schema": 1, "enabled": self.enabled, "pending": self.pending})
            self.problem = ""
        except (OSError, ValueError):
            self.problem = "Changes are in memory only. Could not save warning history."

    def interrupt(self):
        self._clear_since.clear()

    def observe(self, state, *, now=None):
        """Accept only fresh completed checks from a worker in this session.

        Require two independently collected negative results a minute apart.
        An incomplete check or dropped source invalidates the first negative.
        """
        now = time.monotonic() if now is None else now
        before = self.pending.copy()
        for key in TRIPWIRE_KEYS.intersection(state):
            progress = state[key]
            result = progress.result
            facts = result.report if result else {}
            sources = {source for source, count in facts.get("sources", {}).items()
                       if source in SOURCES and type(count) is int and count > 0}
            if result and any(row.tripwire for row in result.findings):
                required = set(self.pending.get(key, []))
                if key == "botnet" and facts.get("feed_matches"):
                    required.update(sources)
                self.pending[key] = sorted(required)
                self._clear_since.pop(key, None)
            elif key in self.pending:
                if (not result or result.state != "clear" or progress.state != "clear"
                        or facts.get("kind") != key or result.findings or facts.get("gaps")
                        or facts.get("unreadable") or facts.get("omitted")
                        or facts.get("matches") or not sources.issuperset(self.pending[key])):
                    self._clear_since.pop(key, None)
                elif now - self._clear_since.setdefault(key, now) >= CLEAR_SECONDS:
                    self._clear_since.pop(key)
                    del self.pending[key]
        if before != self.pending or self.problem:
            self.save()
        return self.pending.keys() - before.keys()
