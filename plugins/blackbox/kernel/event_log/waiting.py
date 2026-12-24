"""Events that could not go into the log yet, one small file each (what ``audit`` does for its records).

WHY: a writer waits only :data:`..LOCK_SECONDS` for the log's lock (an agent's hook must not stall), and it used to
drop the event when another process still held it (BB-PENDING-273d5e). Now the event is kept here, and whoever holds
the lock next — a writer, or a reader — puts it in the log.

Usage::

    event["entry"] = new_entry()                 # when it happens: its place in line
    keep(folder, event)                          # OSError when it can not be written
    found, more = entries(folder, is_sent)       # [(path, event)], the oldest first; call it under the log's lock

An entry's name sorts by when it happened, and one process never hands out the same or an earlier moment twice, so a
writer's events stay in its order. The log keeps the name with the event: a file whose writer died before removing it
is known there and not written twice.
"""

from __future__ import annotations

import json
import logging
import os
import secrets
import threading
import time
from pathlib import Path
from typing import Callable

from ..bounded_files import atomic_write, read_small_text

_FOLDER = "waiting"
_SUFFIX = ".json"
_DAMAGED = ".damaged"
#: The largest kept event, written or read (an event is some hundred bytes).
MAX_ENTRY_BYTES = 64 * 1024
#: The most kept events one holder of the lock writes: the others wait for the lock meanwhile.
MAX_PER_PASS = 500
#: The most events that may wait. WHY a limit: a program of the same user can hold the lock for good. As many as the log
#: itself keeps (``MAX_EVENTS``): more would be trimmed from it at once.
MAX_WAITING = 5000
#: The damaged files kept to look into; the older ones are removed.
MAX_DAMAGED = 5
_lock = threading.Lock()
_last_moment = 0
logger = logging.getLogger(__name__)


def new_entry() -> str:
    """The name of an event that happens now, after every one this process named before (also if the clock is set back)."""
    global _last_moment
    with _lock:
        _last_moment = max(time.time_ns(), _last_moment + 1)
        return f"{_last_moment:020d}-{os.getpid()}-{secrets.token_hex(4)}"


def keep(folder: Path, event: dict) -> None:
    """Keep *event* (its ``entry`` names it) until someone holds the log's lock. Written whole, for the owner only.
    ``OSError`` when it can not be written, is larger than :func:`entries` reads, or :data:`MAX_WAITING` wait already."""
    text = json.dumps(event)   # ASCII: its characters are its bytes
    if len(text) > MAX_ENTRY_BYTES:
        raise OSError(f"the event is larger than {MAX_ENTRY_BYTES} bytes")
    if len(_names(folder)) >= MAX_WAITING:
        raise OSError(f"{MAX_WAITING} events wait already")
    atomic_write(folder / _FOLDER / (event["entry"] + _SUFFIX), text, mode=0o600)


def _names(folder: Path) -> list[str]:
    try:
        return sorted(name for name in os.listdir(folder / _FOLDER) if name.endswith(_SUFFIX))
    except OSError:   # no such folder: nothing was ever kept
        return []


def kept_names(folder: Path) -> tuple[str, ...]:
    """The kept events' names, the oldest first (empty: none)."""
    return tuple(_names(folder))


def entries(folder: Path, is_sent: Callable[[dict], bool]) -> tuple[list[tuple[Path, dict]], bool]:
    """The oldest kept events with their files, at most :data:`MAX_PER_PASS`, and whether more may be waiting. A file is
    read as a small regular file, never through a link: one that can not be read so stays, with a warning. One that is
    no event the log writes (*is_sent*; only something other than this Blackbox makes one) is set aside under another name."""
    found: list[tuple[Path, dict]] = []
    for name in _names(folder):
        if len(found) >= MAX_PER_PASS:
            return found, True
        path = folder / _FOLDER / name
        text = read_small_text(str(path), MAX_ENTRY_BYTES, nofollow=True)
        if text is None:
            logger.warning("blackbox: a kept event (%s) can not be read: refused, too large, or no regular file", name)
            continue
        event = _event(text)
        if event.get("entry") == name.removesuffix(_SUFFIX) and is_sent(event):
            found.append((path, event))
        else:
            logger.warning("blackbox: a kept file (%s) holds no event this log writes and was set aside", name)
            _set_aside(path, text)
    return found, False


def _event(text: str) -> dict:
    """The JSON object *text* holds, or an empty one."""
    try:
        event = json.loads(text)
    except (ValueError, RecursionError):
        return {}
    return event if isinstance(event, dict) else {}


def _set_aside(path: Path, text: str) -> None:
    try:
        atomic_write(path.with_suffix(_DAMAGED), text, mode=0o600)
        os.unlink(path)
        damaged = [each for each in path.parent.iterdir() if each.suffix == _DAMAGED]
        damaged.sort(key=lambda each: each.lstat().st_mtime_ns, reverse=True)
        for old in damaged[MAX_DAMAGED:]:
            os.unlink(old)
    except OSError as failure:
        logger.warning("blackbox: a damaged kept event (%s) could not be set aside: %s", path.name, failure)


def remove(path: Path) -> None:
    """Remove a kept event that is in the log now; one that stays is recognised there by its name."""
    try:
        os.unlink(path)
    except OSError as failure:
        logger.debug("blackbox: a kept event's file (%s) stays: %s", path.name, failure)


__all__ = ["entries", "keep", "kept_names", "new_entry", "remove"]
