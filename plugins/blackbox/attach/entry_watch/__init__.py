"""Blackbox's entry in Hermes's and OpenClaw's settings, watched: one that disappears without Blackbox's own switch-off
is put back at once and reported (DEC-424).

WHY: those two agents load Blackbox because their settings name it, so an entry that goes missing (an update, an editor,
another program) has to be noticed. The coding agents have the same watch over their hooks (``agent_hooks.protect.hook_watch``).

``auto_attach`` is about agents Blackbox never joined; this is about one it was in, so it does not ask it. An agent the
person switched off (:mod:`..declined`, recorded before the entry goes) is left alone. Settings that can not be read, an
empty file among them, are reported and never written: they are no proof that an entry was taken out. The package keeps the reports (:mod:`..entry_record`); it may not write the audit log, so the
dashboard says them (``dashboard.background.entry_reports``).

Usage::

    WATCH.look([("hermes", "/home/me/.hermes"), ...])   # every sweep, before it attaches anything
    row = WATCH.attach_again("hermes", home, attach)    # every attach a sweep then makes: it says what it put back
    record.say_each(tell)                               # tell({"kind", "target", "outcome"})
"""

from __future__ import annotations

import logging
import os
from collections import Counter
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping, Optional

from ...kernel import yaml_files
from .. import declined, entry_record as record, hermes_homes, openclaw_bridge, openclaw_discovery, serial

logger = logging.getLogger(__name__)

#: The findings a loss is recorded as (never shared: source ``custom``).
ENTRY_LOST_ID, UNREADABLE_ID = "self-protection:agent-entry-removed", "self-protection:agent-settings-unreadable"
#: What became of a lost entry (a loss's ``outcome``).
RESTORED, NOT_RESTORED, UNREADABLE = "restored", "not-restored", "unreadable"
#: How many looks in a row must fail to read an agent's settings before that is said: one may meet a half-written file.
UNREADABLE_LOOKS = 2


def _settings_file(kind: str, target: str) -> Path:
    path = Path(target).expanduser()
    return path / "config.yaml" if kind == "hermes" else openclaw_discovery._openclaw_config_path(path)


def _in_settings(kind: str, file: Path) -> Optional[bool]:
    """Whether the agent whose settings are *file* loads Blackbox; None when that can not be read."""
    try:
        if kind == "hermes":
            return hermes_homes.loads_blackbox(yaml_files.load_for_edit(file))
        return openclaw_discovery.loads_blackbox(openclaw_discovery._load_openclaw_config(file))
    except (OSError, ValueError, RecursionError) as exc:
        logger.debug("blackbox.attach: could not read %s: %s", file, exc)
        return None


def _stamp(file: Path) -> Optional[tuple[int, ...]]:
    """What changes whenever *file* does (its change time too, which a program can not set back)."""
    try:
        facts = os.stat(file)
    except OSError:
        return None
    return facts.st_dev, facts.st_ino, facts.st_size, facts.st_mtime_ns, facts.st_ctime_ns


class EntryWatch:
    """One process's watch: what it saw last, so that an unchanged file is not read again and a lasting trouble is said once."""

    def __init__(self) -> None:
        self.reset()

    def reset(self) -> None:
        """Forget what was seen (a new process starts like this)."""
        self._intact: dict[str, tuple[int, ...]] = {}   # settings files seen holding the entry, as they were then
        self._unread: Counter[str] = Counter()          # looks in a row that could not read an agent's settings
        self._failed: set[str] = set()                  # lost entries already reported as not put back

    @serial.serialized
    def look(self, targets: Iterable[tuple[str, str | Path]]) -> list[dict[str, Any]]:
        """Compare each found agent of *targets* with what is on record; put a lost entry back and keep a report of it.
        Answers the attach row of each entry it put back or tried to. Never raises: the sweep goes on without it."""
        known, rows = record.known(), []
        for kind, target in targets:
            try:
                row = self._look_at(kind, str(target), known)
            except Exception:  # health: allow BLE001 -- one agent's trouble never stops the watch or the sweep after it
                logger.warning("blackbox.attach: could not check Blackbox's entry in %s", target, exc_info=True)
                continue
            if row is not None:
                rows.append(row)
        return rows

    @serial.serialized
    def attach_again(self, kind: str, target: str | Path, attach: Callable[[], Optional[Mapping[str, Any]]]) -> dict[str, Any]:
        """Run *attach*, a sweep's own attach of one agent, and answer its row. An entry on record that it found gone and put
        back is reported as :meth:`look` reports one. WHY (BB-369): an entry taken out after the look was put back by the
        attach that followed it, and nobody was told. The attach says so itself (``enabled``): any look before it leaves a gap."""
        key = declined.key(kind, target)
        watched = key in record.known() and not declined.is_declined(kind, target)   # before: the attach puts it on record
        row = dict(attach() or {})
        if watched and row.get("enabled"):
            self._report(kind, str(target), key, row, restored=bool(row.get("ok")))
        return row

    def _look_at(self, kind: str, target: str, known: set[str]) -> Optional[dict[str, Any]]:
        key = declined.key(kind, target)
        state = self._state(kind, target, key)
        if state:
            self._unread.pop(key, None)
            self._failed.discard(key)
            if key not in known and not declined.is_declined(kind, target):
                record.attached(key)   # put there by an older Blackbox or another process
            return None
        # Read AFTER the settings: a switch-off is on record before its entry goes.
        if key not in known or declined.is_declined(kind, target):
            return None
        if state is None:
            self._note_unreadable(kind, target, key)
            return None
        return self._put_back(kind, target, key)

    def _state(self, kind: str, target: str, key: str) -> Optional[bool]:
        file = _settings_file(kind, target)
        stamp = _stamp(file)
        if stamp is not None and self._intact.get(key) == stamp:
            return True
        state = _in_settings(kind, file)
        if state and stamp is not None:
            self._intact[key] = stamp   # taken before the read: a write in between is read next time
        else:
            self._intact.pop(key, None)
        return state

    def _note_unreadable(self, kind: str, target: str, key: str) -> None:
        self._unread[key] += 1
        if self._unread[key] == UNREADABLE_LOOKS:
            record.leave({"kind": kind, "target": target, "outcome": UNREADABLE})

    def _put_back(self, kind: str, target: str, key: str) -> dict[str, Any]:
        self._unread.pop(key, None)
        file = _settings_file(kind, target)
        before = _stamp(file)
        attach_one = hermes_homes.attach_hermes if kind == "hermes" else openclaw_bridge.attach_openclaw
        row = dict(attach_one(Path(target)))
        if not row.get("ok") and _stamp(file) != before:   # another program is writing it: the next look judges what it leaves
            logger.info("blackbox.attach: %s changed while Blackbox's entry was put back (%s)", file, row.get("error"))
            return row
        self._report(kind, target, key, row, restored=bool(row.get("ok")) and _in_settings(kind, file) is True)
        return row

    def _report(self, kind: str, target: str, key: str, row: Mapping[str, Any], *, restored: bool) -> None:
        """Keep a report of *key*'s lost entry; one that can not be put back is reported once until it is."""
        if restored:
            self._failed.discard(key)
        if restored or key not in self._failed:
            logger.warning("blackbox.attach: Blackbox's entry was gone from %s (%s); %s", target, kind,
                           "put back" if restored else f"it could not be put back: {row.get('error') or 'unknown'}")
            record.leave({"kind": kind, "target": target, "outcome": RESTORED if restored else NOT_RESTORED,
                          **({"settings": str(row["settings"])} if restored and row.get("settings") else {})})
        if not restored:
            self._failed.add(key)


#: This process's one watch.
WATCH = EntryWatch()

__all__ = ["ENTRY_LOST_ID", "NOT_RESTORED", "RESTORED", "UNREADABLE", "UNREADABLE_ID", "WATCH", "EntryWatch", "record"]
