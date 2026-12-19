"""Out-of-memory kills inside Blackbox's DKG node: the count, and the mark that says so (BB-028).

Live round 6 (4 GB): the kernel killed the node's graph store mid-sync and nothing in Blackbox
said so; the sync simply stopped moving. A kill is never silent now. On Linux the node's cgroup
counts every process the kernel killed in it, by any OOM killer — the unit's memory cap or the
whole machine running out (``memory.events`` ``oom_kill``; the node's store is its child, in the
same cgroup). ``sync`` reads that count on the dashboard's beat and hands it to :func:`note`,
which works out how many kills are NEW, keeps the running total in the mark
(``<BLACKBOX_HOME>/node-memory-kills.json``) and returns the new ones, so the caller records an
event for each. Health reads :func:`reason` and raises an alarm for :data:`REPORT_SECONDS` after
the last kill.

The cgroup's count starts at 0 whenever systemd creates the unit's cgroup again (a node restart
that emptied it), so a count from a cgroup other than the one on record, or one lower than the
last one seen, is all new.

A kill that takes the node's MAIN process is the one that count loses (BB-044, live round 7): the
unit stops, systemd removes its cgroup and makes it again at 0 before the next beat. The PARENT
cgroup (the slice) still counts it, because a cgroup's count covers everything below it and
outlives the child. So the mark also keeps the main process seen last and the parent's count, and
when that process is another one, or gone, at the next beat, what the parent counted in between is
new. WHY only then: the parent also counts other programs' kills; they are the node's only when
its main process ended in the same beat (an unrelated program killed in that same beat is counted
too: a rare extra alarm, never a missed one). A parent count that went down (a reboot) is a new
baseline, not a kill.

Usage::

    new = note(cgroup_dir, oom_kill_count,     # kills since the last note (0: none)
               process=node_pid, parent=parent_cgroup_dir, around=parent_oom_kill_count)
    new = note_stopped(parent_count)           # no node runs: kills that took it since the last note
    parent_on_record()                         # the parent cgroup to read for note_stopped ("": none)
    reason()                                   # "" or what health says
    alarms(reason())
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

MARK_NAME = "node-memory-kills.json"
#: How long after the last kill health keeps the alarm up.
REPORT_SECONDS = 24 * 60 * 60
_MARK_MAX_BYTES = 4096
HINT = ("nothing to do if it stays rare: the node restarts its store and the sync carries on from "
        "where it was; if it repeats, close programs you do not need or give this machine more memory")


def mark_path(home: Optional[Path] = None) -> Path:
    return (home or constants.blackbox_home()) / MARK_NAME


def _read(home: Optional[Path]) -> dict:
    path = mark_path(home)
    try:
        if not stat.S_ISREG(os.lstat(path).st_mode):
            return {}
        data = json.loads(read_small_text(str(path), _MARK_MAX_BYTES, nofollow=True) or "{}")
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _count(value: object) -> int:
    return value if type(value) is int and value >= 0 else 0


def _exact_count(value: object) -> Optional[int]:
    return value if type(value) is int and value >= 0 else None


def _main_process_kills(record: dict, process: Optional[int], parent: str, around: Optional[int]) -> int:
    """Kills the parent cgroup counted since the last note, when the node's main process on record
    is no longer the one running (*process*: None when no node runs) — else 0."""
    was, before = _exact_count(record.get("process")), _exact_count(record.get("around"))
    if was is None or was == process or around is None or before is None or record.get("parent") != parent:
        return 0
    return max(around - before, 0)


def _write(home: Optional[Path], record: dict, fields: dict, new: int, now: Optional[float]) -> None:
    stamp = time.time() if now is None else now
    path = mark_path(home)
    path.parent.mkdir(parents=True, exist_ok=True)
    atomic_write(path, json.dumps({**fields, "total": _count(record.get("total")) + new,
                                   "last_at": stamp if new else record.get("last_at")}) + "\n", mode=0o600)


def note(cgroup: str, count: int, home: Optional[Path] = None, now: Optional[float] = None, *,
         process: Optional[int] = None, parent: str = "", around: Optional[int] = None) -> int:
    """Record that the node's cgroup *cgroup* has counted *count* OOM kills; return how many are new.

    New is ``count`` minus the count last seen for the same cgroup, or all of ``count`` for a
    cgroup not on record or a count that went down (a fresh cgroup started again at 0). When the
    node's main process *process* is not the one on record, what the parent cgroup *parent*
    counted since (*around* now) is new too — the kill that restarted the whole node (BB-044).
    *process*, *parent* and *around* are None / "" where the system can not tell them."""
    record = _read(home)
    seen = _count(record.get("seen"))
    same = record.get("cgroup") == cgroup and count >= seen
    new = max(count - seen if same else count, _main_process_kills(record, process, parent, around))
    fields = {"cgroup": cgroup, "seen": count, "process": process, "parent": parent, "around": around}
    if same and new == 0 and all(record.get(key) == value for key, value in fields.items()):
        return 0
    _write(home, record, fields, new, now)
    return new


def note_stopped(around: Optional[int], home: Optional[Path] = None, now: Optional[float] = None) -> int:
    """No node runs. Return the kills the parent cgroup counted since the last note if a main
    process was on record then (it was killed and has not come back yet), and take it off the
    record, so kills of other programs while the node stays down are never counted as its own.
    *around* None (the parent's count can not be read) leaves the record as it is: the next
    :func:`note` still compares against it."""
    record = _read(home)
    if around is None or _exact_count(record.get("process")) is None:
        return 0
    new = _main_process_kills(record, None, str(record.get("parent") or ""), around)
    fields = {"cgroup": record.get("cgroup"), "seen": _count(record.get("seen")), "process": None,
              "parent": record.get("parent"), "around": around}
    _write(home, record, fields, new, now)
    return new


def parent_on_record(home: Optional[Path] = None) -> str:
    """The parent cgroup folder the last :func:`note` recorded ("" when none)."""
    parent = _read(home).get("parent")
    return parent if isinstance(parent, str) else ""


def reason(home: Optional[Path] = None, now: Optional[float] = None) -> str:
    """What health says while the last kill is recent ("" otherwise): how many, and when the last was."""
    record = _read(home)
    last = record.get("last_at")
    total = _count(record.get("total"))
    stamp = time.time() if now is None else now
    if not total or not isinstance(last, (int, float)) or stamp - last > REPORT_SECONDS:
        return ""
    when = time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(last))
    return f"{total} kill{'s' if total != 1 else ''} so far, the last at {when}"


def alarms(why: str) -> list[tuple[str, str, str]]:
    """Health's ``(class, message, what to do)`` while a kill is recent (*why*: :func:`reason`)."""
    return [("action", f"the threat-graph node ran out of memory and the system stopped part of it ({why})",
             HINT)] if why else []


__all__ = ["HINT", "MARK_NAME", "REPORT_SECONDS", "alarms", "mark_path", "note", "note_stopped",
           "parent_on_record", "reason"]
