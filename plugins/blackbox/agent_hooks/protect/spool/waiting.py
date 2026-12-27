"""Signed notes that came before the engine was asked about their call: they wait until they can be checked (BB-421, DEC-459).

WHY: on a busy machine a hook gives up, refuses the call and leaves its signed note while its question still waits for the
engine. The key that proves the note comes with that question. Recorded at once, the note could not be proven, so the engine's
late answer was recorded beside it: one refusal, two rows, one of them often "allow".

A note waits at most :data:`WAIT_SECONDS`, and at most :data:`MAX_WAITING` wait. What it proves to be then is for
:mod:`.judged_again`. None is lost: one that can not wait is recorded at once, and one whose time is up as it is, marked not
verified. It is kept in memory, where no program can change it, and as a copy in Blackbox's own data folder, never in the spool,
which an agent can write: a dashboard that stops leaves the copies, and the next one records them at its first look (the
questions they waited for ended with the old one).

Usage (``spool.replay``, one look at a time)::

    waiting.wait(name, entry)      # True: kept for a later look; False: record it now
    for entry in waiting.ready():  # those that can be checked now, or waited long enough
    waiting.about(event)           # a note about this call still waits: its engine's answer is not recorded yet
"""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any, Iterator, Mapping, NamedTuple

from ....kernel import constants
from ....kernel.bounded_files import read_json_object, write_json_object
from .. import late_calls
from ..answers import SIGNATURE

#: How long a note waits for its call's question: a dashboard too busy to read a question for longer than this has two rows
#: instead of one, and every refusal made while no dashboard ran is shown this much later.
WAIT_SECONDS = 15.0
#: The most notes that wait at a time. WHY so few: one may hold 512 KB, and any program can leave signed ones.
MAX_WAITING = 50


class _Waiting(NamedTuple):
    entry: dict[str, Any]
    event: Mapping[str, Any]
    until: float


_waiting: dict[str, _Waiting] = {}


def _folder() -> Path:
    return constants.blackbox_home() / "agent-hooks" / "waiting-notes"


def _event(entry: dict[str, Any]) -> Mapping[str, Any]:
    from .. import events   # late: events imports the guard
    return events.acting_event(events.validate(entry["body"]))[0]


def wait(name: str, entry: dict[str, Any]) -> bool:
    """Whether the spooled note *entry* waits from now on: a signed one about a call the engine was not asked about yet."""
    if not entry.get(SIGNATURE) or len(_waiting) >= MAX_WAITING:
        return False
    try:
        event = _event(entry)
    except ValueError:
        return False   # not an event: nothing to wait for
    if not event["tool_call_id"] or late_calls.signed(event, entry) is not None:
        return False
    if not write_json_object(_folder() / name, entry, what="a hook's note that waits to be checked", mode=0o600):
        return False   # it would be lost with this process
    _waiting[name] = _Waiting(entry, event, time.monotonic() + WAIT_SECONDS)
    return True


def ready() -> Iterator[dict[str, Any]]:
    """The notes to record now, each one handed out once: its copy is deleted first, as a spooled file is."""
    for name, note in list(_waiting.items()):
        if time.monotonic() >= note.until or late_calls.signed(note.event, note.entry) is not None:
            del _waiting[name]
            (_folder() / name).unlink(missing_ok=True)
            yield note.entry
    for path in sorted(_folder().glob("*.json")):
        if path.name in _waiting:
            continue
        entry = read_json_object(path)   # an earlier dashboard's
        path.unlink(missing_ok=True)
        if entry is not None and isinstance(entry.get("body"), dict):
            yield entry


def about(event: Mapping[str, Any]) -> bool:
    """Whether a note about *event*'s call still waits."""
    return any(late_calls.same_call(event, note.event) for note in _waiting.values())


def reset() -> None:
    """Forget every waiting note, as a dashboard that stops does: the copies stay (tests)."""
    _waiting.clear()


__all__ = ["MAX_WAITING", "WAIT_SECONDS", "about", "ready", "reset", "wait"]
