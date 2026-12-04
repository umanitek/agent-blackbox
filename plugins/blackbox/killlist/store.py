"""The last-good kill list on disk (R14) — what the hook enforces.

The ruleset refresh writes here only after a list passed the signature
check and the blast-radius gates; the hook reads here on every call.
Anything that goes wrong on the way (an unreadable graph, a bad signature,
a refused version, a clock problem) simply never writes, so the last good
list stays in force. One lock, atomic tmp+rename, the plugin's store shape.

Usage::

    store = LastGoodStore()                       # $BLACKBOX_HOME/kill_list.json
    store.current()                               # KillList or None
    store.remember(decision, kill_list.day)       # after gates.admit accepted a version
    store.current().held                          # entries of that version still in their 24 h hold
"""

from __future__ import annotations

import json
import logging
import threading
from pathlib import Path
from typing import Any, Optional

from ..kernel import constants
from .gates import Decision
from .statement import KillEntry, KillList
from ..kernel.bounded_files import atomic_write

logger = logging.getLogger(__name__)
_STORE_FILE = "kill_list.json"


class LastGoodStore:
    def __init__(self, path: Optional[Path] = None) -> None:
        self._path = path or (constants.blackbox_home() / _STORE_FILE)
        self._lock = threading.Lock()

    def current(self) -> Optional[KillList]:
        with self._lock:
            return self._load()

    def remember(self, decision: Decision, day: str) -> None:
        """Persist the entries a decision put in force (refused decisions are not written)."""
        if decision.refused:
            return
        with self._lock:
            self._save(KillList(version=decision.version, day=day, entries=decision.applied, held=decision.deferred))

    def _load(self) -> Optional[KillList]:
        """The stored list, read entry by entry: a bad entry is dropped and reported, the rest stay
        in force. WHY (LES-72c44c; pentest 2026-12-03, E9): one malformed entry returned None, so the
        whole list stopped being enforced while the protection still read "on"."""
        try:
            data: dict[str, Any] = json.loads(self._path.read_text(encoding="utf-8-sig"))
            entries, held = self._entries(data.get("entries")), self._entries(data.get("held"))
            return KillList(version=int(data.get("version", 0)), day=str(data.get("day") or ""), entries=entries, held=held)
        except (OSError, ValueError, TypeError, AttributeError):
            return None

    def _entries(self, items: Any) -> tuple[KillEntry, ...]:
        """The valid entries of one stored list; each bad one is dropped with a warning."""
        read = [KillEntry.from_json(item) if isinstance(item, dict) else None for item in (items if isinstance(items, list) else [])]
        bad = sum(1 for entry in read if entry is None)
        if bad:
            logger.warning("blackbox: %d unreadable kill list entr%s in %s dropped; the other %d stay in force",
                           bad, "y" if bad == 1 else "ies", self._path.name, len(read) - bad)
        return tuple(entry for entry in read if entry is not None)

    def _save(self, kill_list: KillList) -> None:
        try:
            self._path.parent.mkdir(parents=True, exist_ok=True)
            atomic_write(self._path, json.dumps({"version": kill_list.version, "day": kill_list.day,
                                       "entries": [e.as_json() for e in kill_list.entries],
                                       "held": [e.as_json() for e in kill_list.held]}))
        except OSError as exc:
            logger.warning("blackbox: could not save the kill list (%s); the previous one stays in force", exc)
