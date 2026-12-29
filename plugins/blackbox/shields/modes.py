"""How the shields' registry reads one shield's mode (split from the package entry by the size alarm), and what a
shield enforces when its saved settings can not be read.

Usage (inside :mod:`shields` only)::

    mode = mode_of(shield)     # its ShieldMode; a mode that can not be read is marked ``unreadable``
    mode = guarded("network-shield", lambda: from_entry(shield_entry()))   # each shield's own ``current()``

A mode that can not be read (its section is there but corrupt: ``setting_lists.UnreadableSection``, or the read
raised) is NEVER "off": the shield keeps enforcing the last mode it read well in this process, or, with none, its
protective default — on, with no optional choice (its built-in protection runs). The mode is marked ``unreadable``,
so every change to it waits for the person (``approvals.weakening``), and each failure is recorded ONCE as a HIGH
finding until the shield reads well again (LES-159: unknown takes the protective branch; LES-166: what is in force
is said, never a saved flag).

Once ACROSS PROCESSES too (the review's AK1): every hook call is a process of its own, so "once per process" would
be one HIGH finding per hook call while the section stays corrupt. A small mark under the Blackbox home
(:data:`MARK_NAME`: shield id -> when its last finding was recorded and how many repeats were combined since) keeps
a failure that lasts to ONE finding per :data:`REPEAT_WINDOW_SECONDS`; the next one after the window says how many
repeats it stands for (``detail.repeats``), as the conversation-read audit combines repeat reads. The mark is
written only once the finding was kept (a failed write must not hide the next process's finding). A good read in a
process that saw the failure clears the shield's mark, so a new failure after a repair is told at once. The mark is
bookkeeping: when it can not be read or written, the finding is recorded anyway (a failed bookkeeping step never
drops a finding). It is read and written only on the failure path, never on a good read's.
"""

from __future__ import annotations

import dataclasses
import logging
import json
import threading
import time
from pathlib import Path
from typing import Callable, Optional

from ..kernel import bounded_files, constants
from .contract import Shield, ShieldMode

#: The package's own logger (the entry's name), so its lines read as before the split.
logger = logging.getLogger(__name__.rsplit(".", 1)[0])


#: The last mode each shield read well in this process, and the shields whose read fails now (one HIGH finding per
#: failure, not one per read: a hook call reads every shield's mode).
_LAST_GOOD: dict[str, ShieldMode] = {}
_FAILING: set[str] = set()
_LOCK = threading.Lock()
#: What a shield enforces with no good read yet: on, with no optional choice.
PROTECTIVE_DEFAULT = ShieldMode(enabled=True, unreadable=True)
#: Repeats of one shield's failure within this window, in any process, are one finding (module doc).
REPEAT_WINDOW_SECONDS = 3600
#: The cross-process mark, under the Blackbox home.
MARK_NAME = "shield-settings-unreadable.json"
#: The mark holds one small row per shield; anything larger is not ours and reads as no mark.
MARK_MAX_BYTES = 16 * 1024
#: The clock the mark is judged by (a module attribute, so a test moves it).
_now = time.time


def mode_of(shield: Shield) -> ShieldMode:
    """*shield*'s mode now (``shield.mode()``); one that can not be read keeps protecting (module doc)."""
    return guarded(shield.id, shield.mode)


def guarded(shield_id: str, read: Callable[[], ShieldMode]) -> ShieldMode:
    """*read()*, the shield's mode from its saved settings; when it raises (a corrupt section raises
    ``setting_lists.UnreadableSection``), the mode the shield keeps enforcing instead (module doc). Each shield's
    ``mode.current()`` reads through this, so every caller — the hooks' snapshot, the sandbox, the enforcer — sees
    the same protective answer, never "off"."""
    try:
        mode = read()
    except Exception as exc:   # health: allow BLE001 -- any failure to read is "could not tell", never "off"
        return _unreadable(shield_id, exc)
    if mode.unreadable:   # already the kept mode of an inner guard (mode_of over a shield's own current())
        return mode
    with _LOCK:
        _LAST_GOOD[shield_id] = mode
        recovered = shield_id in _FAILING
        _FAILING.discard(shield_id)
    if recovered:
        _clear_mark(shield_id)
    return mode


def _unreadable(shield_id: str, exc: Exception) -> ShieldMode:
    with _LOCK:
        last = _LAST_GOOD.get(shield_id)
        first = shield_id not in _FAILING
        _FAILING.add(shield_id)
    kept = dataclasses.replace(last, unreadable=True) if last is not None else PROTECTIVE_DEFAULT
    if first:
        logger.error("blackbox: shield %s settings could not be read (%s); it keeps protecting with %s",
                     shield_id, type(exc).__name__, "its last good settings" if last else "its protective default")
        repeats = _repeats_to_tell(shield_id)
        if repeats is not None and _record(shield_id, "its last good settings" if last else
                                           "its protective default (on, no optional choice)", repeats):
            _mark_told(shield_id)   # WHY only now: a mark for a finding the log did not keep hides the next one
    return kept


def _mark_path() -> Path:
    return constants.blackbox_home() / MARK_NAME


def _read_mark() -> dict[str, dict[str, float]]:
    """The mark's rows; {} when there is none or it can not be read (then the finding is told: module doc)."""
    try:
        text = bounded_files.read_small_text(str(_mark_path()), MARK_MAX_BYTES, nofollow=True)
        rows = json.loads(text) if text else {}
    except (OSError, ValueError):
        return {}
    return {key: row for key, row in rows.items() if isinstance(row, dict)} if isinstance(rows, dict) else {}


def _write_mark(rows: dict[str, dict[str, float]]) -> None:
    try:
        bounded_files.atomic_write(_mark_path(), json.dumps(rows, sort_keys=True), mode=0o600)
    except OSError:   # bookkeeping only: the finding was (or is) told either way
        logger.warning("blackbox: the unreadable-settings mark could not be kept", exc_info=True)


def _repeats_to_tell(shield_id: str) -> Optional[int]:
    """None when another process told this failure within the window (its repeat is counted in the mark); else the
    repeats the finding to record now stands for. The mark is restarted only once that finding is kept
    (:func:`_mark_told`)."""
    rows, now = _read_mark(), _now()
    row = rows.get(shield_id) or {}
    told, repeats = row.get("told"), row.get("repeats")
    if isinstance(told, (int, float)) and isinstance(repeats, int) and 0 <= now - told < REPEAT_WINDOW_SECONDS:
        rows[shield_id] = {"told": told, "repeats": repeats + 1}
        _write_mark(rows)
        return None
    return repeats if isinstance(repeats, int) and repeats > 0 else 0


def _mark_told(shield_id: str) -> None:
    """The shield's finding was kept now: the window restarts, with no repeats yet."""
    rows = _read_mark()
    rows[shield_id] = {"told": _now(), "repeats": 0}
    _write_mark(rows)


def _clear_mark(shield_id: str) -> None:
    rows = _read_mark()
    if rows.pop(shield_id, None) is not None:
        _write_mark(rows)


def _record(shield_id: str, kept: str, repeats: int) -> bool:
    """The HIGH finding of one shield's settings that can not be read (best effort: a hook's path is fail-open);
    *repeats* is how many combined repeats it also stands for (module doc). Answers whether the log kept it."""
    from .. import audit
    finding = {"identifier": "blackbox-shield-settings-unreadable", "category": "self-protection", "severity": "high",
               "title": f"{shield_id}'s saved settings could not be read; it keeps protecting with {kept}",
               "tool_name": "blackbox-settings", "confirmed": True, "source": "custom"}
    try:
        if audit.record(event="shields.settings_unreadable", findings=[finding],
                        detail={"shield": shield_id, "kept": kept, "repeats": repeats}):
            return True
    except Exception:   # health: allow BLE001 -- the error line above stays; the protection itself is not affected
        logger.warning("blackbox: the unreadable-settings finding for %s was not recorded", shield_id, exc_info=True)
        return False
    logger.warning("blackbox: the unreadable-settings finding for %s was not kept by the audit log", shield_id)
    return False


__all__ = ["MARK_NAME", "PROTECTIVE_DEFAULT", "REPEAT_WINDOW_SECONDS", "guarded", "mode_of"]
