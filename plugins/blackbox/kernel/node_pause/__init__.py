"""Blackbox's DKG node paused for want of disk space: the floor, and the mark that says so (FIX-0624).

EF-036 / EF-037: the node's first graph download filled the disk, other apps failed, and the graph
store came back corrupt ("WAL recovery stopped"). Blackbox can not slow the node's download, only
stop and start the node. Owner decision D-5: STOP the node when the disk holding its store has less
free than :func:`floor_bytes` (2 GiB, or 2 % of the disk when that is more), say so loudly, and start
it again by itself once :data:`RESUME_MARGIN_BYTES` more is free (so it does not flap at the line).

This module is the arithmetic and the mark (``<BLACKBOX_HOME>/node-paused-disk.json``), read by
health; the stop and start themselves go through the node's service (``sync``). While the mark is
there, nothing else restarts the node (a sync's restart honours it).

Usage::

    should_pause(free, total)      # True below the floor
    may_resume(free, total)        # True at the floor + the margin
    write(free, total); reason(); since(); clear()
"""

from __future__ import annotations

import json
import os
import stat
import time
from pathlib import Path
from typing import Optional

from .. import constants
from ..bounded_files import atomic_write, read_small_text

GIB = 1024 ** 3
FLOOR_MIN_BYTES = 2 * GIB
FLOOR_SHARE = 0.02
RESUME_MARGIN_BYTES = 1 * GIB
MARK_NAME = "node-paused-disk.json"
HINT = "free up space on that disk; the node starts again by itself once there is room"


def floor_bytes(total: int) -> int:
    """The free space below which the node is paused, for a disk of *total* bytes."""
    return max(FLOOR_MIN_BYTES, int(total * FLOOR_SHARE))


def should_pause(free: int, total: int) -> bool:
    return free < floor_bytes(total)


def may_resume(free: int, total: int) -> bool:
    return free >= floor_bytes(total) + RESUME_MARGIN_BYTES


def mark_path(home: Optional[Path] = None) -> Path:
    return (home or constants.blackbox_home()) / MARK_NAME


def write(free: int, total: int, home: Optional[Path] = None, now: Optional[float] = None) -> None:
    """Record the pause (after the node was stopped)."""
    path = mark_path(home)
    path.parent.mkdir(parents=True, exist_ok=True)
    atomic_write(path, json.dumps({"since": now if now is not None else time.time(), "free": int(free),
                                   "floor": floor_bytes(total)}) + "\n", mode=0o600)


def clear(home: Optional[Path] = None) -> None:
    try:
        mark_path(home).unlink()
    except FileNotFoundError:
        pass


def reason(home: Optional[Path] = None) -> str:
    """Why the node is paused ("" when it is not): the free space it was paused at and the floor."""
    path = mark_path(home)
    try:
        if not stat.S_ISREG(os.lstat(path).st_mode):
            return ""
    except OSError:
        return ""
    try:
        data = json.loads(read_small_text(str(path), 4096, nofollow=True) or "{}")
        return f"only {int(data.get('free', 0)) / GIB:.1f} GB free, below the {int(data.get('floor', 0)) / GIB:.1f} GB floor"
    except (ValueError, TypeError, AttributeError):
        return "the disk holding its store was nearly full"


def since(home: Optional[Path] = None) -> float:
    """When the node was paused (0.0: it is not). A mark that can not be read is a pause all the same, as in
    :func:`reason`: then when the mark was written."""
    if not reason(home):
        return 0.0
    path = mark_path(home)
    try:
        return float(json.loads(read_small_text(str(path), 4096, nofollow=True) or "{}")["since"])
    except (ValueError, TypeError, KeyError):
        try:
            return os.lstat(path).st_mtime
        except OSError:   # cleared since
            return 0.0


def alarms(why: str) -> list[tuple[str, str, str]]:
    """Health's ``(class, message, what to do)`` while paused (*why*: :func:`reason`)."""
    return [("action", f"the threat-graph node is paused to protect the disk ({why}): checks against the graph are off",
             HINT)] if why else []


__all__ = ["FLOOR_MIN_BYTES", "FLOOR_SHARE", "HINT", "MARK_NAME", "RESUME_MARGIN_BYTES", "alarms", "clear", "floor_bytes",
           "mark_path", "may_resume", "reason", "should_pause", "since", "write"]
