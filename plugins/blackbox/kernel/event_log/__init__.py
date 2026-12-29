"""The engine's event log: what happened, in order, for ``GET /api/v1/events`` (engine SDK design §5.4, P5).

Usage::

    emit("finding", "f-1", "a bad package", agent="codex")   # -> the event, or None when it could not be written
    after(cursor, kinds={"finding"}, limit=500)             # -> Page(items, next_cursor)
    after("now")                                            # no items; next_cursor is the head

Every event carries ``cursor`` (``<epoch>.<seq>``), ``kind``, ``at``, ``ref``, ``summary`` and ``agent`` (whose it
is, "" for none). Several processes write one log (the dashboard, every agent's hook through ``audit``): each
append takes ONE cross-process lock (``bounded_files.file_lock``) and the seq is handed out under it (LES-167).
The newest :data:`MAX_EVENTS` are kept; a reader whose cursor was trimmed, or whose epoch is gone (the log was
lost and started again), gets ONE ``gap`` event first, whatever kinds it asked for — never a silent skip
(LES-226). An event that can not go into the log now (another process keeps the lock, the disk refuses) is kept in a
file of its own (:mod:`.waiting`) and written by the next writer or reader that holds the lock, before anything newer.
Only one that can not be kept either is lost: a warning says so with the count. The caller is never stopped: the
record an event announces (a finding in the audit log) is kept regardless.
"""

from __future__ import annotations

import json
import logging
import os
import secrets
import threading
import time
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Optional

from .. import constants, protected_defaults, query_values
from ..bounded_files import append_line, atomic_write, file_lock, read_json_object, read_jsonl
from . import waiting

#: The kinds the engine writes, each from the one place that makes it happen (BB-142): a finding (``audit``), an
#: agent's ask opened or answered (File Shield's request store), a change held for the person or answered
#: (``approvals``). ``gap`` is no written kind: a reader gets it. The contract's ``Event.kind`` is exactly these.
KINDS = ("finding", "ask.waiting", "ask.answered", "approval.waiting", "approval.done")
#: How each closing kind closed (``Event.outcome``; every other kind has none, ""): an ask ``answered`` by the person
#: or ``expired`` (nobody answered in time, a deny); a held change ``approved``, ``denied``, ``expired`` unanswered,
#: or ``dropped`` (more were waiting than the store keeps). WHY one closing event per way: a program waiting on
#: events must hear every ask and change close, however it closed.
OUTCOMES = {"ask.answered": ("answered", "expired"), "approval.done": ("approved", "denied", "expired", "dropped")}
#: The events kept; older ones are gone (a reader behind them gets a gap).
MAX_EVENTS = 5000
#: Trim when this many events were added since (trimming rewrites the file).
TRIM_EVERY = 500
#: How much of the log's end is read to find its last line; a longer line is looked for in twice as much, and so on.
TAIL_BYTES = 4096
#: The longest wait for the lock (another process appending) before the event is kept in :mod:`.waiting` instead.
#: WHY no longer: an agent's hook waits here; a kept event is first in line at the next lock, so nobody starves.
LOCK_SECONDS = 0.5
#: Events this process could neither write nor keep, by kind.
_lost: Counter[str] = Counter()
_lost_lock = threading.Lock()
logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class Page:
    """Events after a cursor and where the next page starts."""

    items: list
    next_cursor: str


def folder() -> Path:
    """Where the log lives: the kernel's one closed agent-record place (``protected_defaults.AGENT_EVENTS``), which the
    hooks and every sandbox profile close to agents, reads included (an agent sees only its own events, through the API)."""
    return constants.blackbox_home().joinpath(*protected_defaults.AGENT_EVENTS)


def _saved_head() -> Optional[tuple[str, int]]:
    """(epoch, seq) as head.json holds it, or None when there is no readable head."""
    head = read_json_object(folder() / "head.json") or {}
    epoch, seq = head.get("epoch"), head.get("seq")
    if isinstance(epoch, str) and epoch and isinstance(seq, int) and seq >= 0:
        return epoch, seq
    return None


def _head() -> tuple[str, int]:
    """(epoch, seq) of the log. Call it under the lock. A log with no head starts a new epoch at 0 and SAVES it:
    WHY — an epoch that was only returned would differ on the next read, and every cursor handed out from an
    empty log would come back as a gap (the review)."""
    saved = _saved_head()
    if saved is not None:
        return saved
    epoch = "e" + secrets.token_hex(4)
    atomic_write(folder() / "head.json", json.dumps({"epoch": epoch, "seq": 0}), mode=0o600)
    return epoch, 0


def _read_head() -> tuple[str, int]:
    """(epoch, seq) for a reader: the saved head, or — none yet — the one started (and saved) under the lock. When
    the folder can not be written or the lock stays held, an unsaved epoch is answered (fail-open) with a warning."""
    saved = _saved_head()
    if saved is not None:
        return saved
    try:
        folder().mkdir(parents=True, exist_ok=True)
        with file_lock(folder() / "lock", timeout_s=LOCK_SECONDS) as held:
            if held:
                return _head()
        reason = "the event log stayed locked"
    except OSError as failure:
        reason = str(failure)
    logger.warning("blackbox: the event log's head could not be saved: %s", reason)
    return "e" + secrets.token_hex(4), 0


def _row(line: bytes) -> Optional[dict]:
    try:
        row = json.loads(line)
    except (ValueError, RecursionError):
        return None
    return row if isinstance(row, dict) else None


def _log_end(epoch: str) -> tuple[int, bool]:
    """(the seq of the log's last whole line, 0 when it has none of *epoch*; whether the log ends in a torn line).
    WHY: a writer can die between its line and the head, and the head's seq alone would then be given out twice."""
    try:
        with (folder() / "log.jsonl").open("rb") as log:
            size = log.seek(0, os.SEEK_END)
            look = TAIL_BYTES
            while True:
                start = max(0, size - look)
                log.seek(start)
                whole, newline, rest = log.read(size - start).rpartition(b"\n")
                lines = whole.split(b"\n") if newline else []
                for line in reversed(lines if start == 0 else lines[1:]):   # the first may be half a line
                    row = _row(line)
                    if row is not None:
                        return (row["seq"] if row.get("epoch") == epoch and isinstance(row.get("seq"), int) else 0), bool(rest)
                if start == 0:
                    return 0, bool(rest)
                look *= 2
    except FileNotFoundError:
        return 0, False


def _append(events: list[dict], epoch: str, *, torn: bool = False) -> None:
    """Write *events* and the head, and trim. *torn*: the log ends in half a line, which *events* must not continue."""
    lines = "\n".join(json.dumps(event) for event in events)
    append_line(folder() / "log.jsonl", "\n" + lines if torn else lines, mode=0o600)
    seq = events[-1]["seq"]
    atomic_write(folder() / "head.json", json.dumps({"epoch": epoch, "seq": seq}), mode=0o600)
    if seq // TRIM_EVERY > (events[0]["seq"] - 1) // TRIM_EVERY:
        kept = [row for row in read_jsonl(folder() / "log.jsonl") if row.get("epoch") == epoch][-MAX_EVENTS:]
        atomic_write(folder() / "log.jsonl", "".join(json.dumps(row) + "\n" for row in kept), mode=0o600)


def _is_sent(event: dict) -> bool:
    """Whether *event*, read back from a file, is of a kind and an outcome :func:`emit` would have written."""
    kind = event.get("kind")
    return kind in KINDS and event.get("outcome", "") in OUTCOMES.get(kind, ("",))


def _write(*events: dict) -> list[dict]:
    """Put the kept events (one pass of them), then *events*, in the log; return *events* as written, or [] when older
    kept events still wait: a newer one never goes before them. Call it under the lock."""
    epoch, seq = _head()
    last, torn = _log_end(epoch)
    kept, more = waiting.entries(folder(), _is_sent)
    events = () if more else events
    fresh = [event for _path, event in kept]
    if kept:   # a writer may have died, or the disk refused, between the log line and the file's removal
        written = {row.get("entry") for row in read_jsonl(folder() / "log.jsonl") if row.get("epoch") == epoch}
        fresh = [event for event in fresh if event["entry"] not in written]
    numbered = [{**event, "epoch": epoch, "seq": place, "cursor": f"{epoch}.{place}"}
                for place, event in enumerate([*fresh, *events], max(seq, last) + 1)]
    if numbered:
        _append(numbered, epoch, torn=torn)
    for path, _event in kept:
        waiting.remove(path)
    return numbered[len(fresh):]


def emit(kind: str, ref: str = "", summary: str = "", *, agent: str = "", instance: str = "",
         outcome: str = "") -> Optional[dict]:
    """Append one event; return it, or None when it is not in the log yet (it is kept, and gets its cursor when the
    next writer or reader puts it there) or is lost (a warning says so). *agent* is the agent type, *instance* the
    agent instance's session key it is about ("" when none): an agent reads only its own instance's events (U1). A
    kind not in :data:`KINDS` is refused (None, a warning): the contract names only what is sent."""
    if kind not in KINDS:
        logger.warning("blackbox: an event of unknown kind %r was not written", kind)
        return None
    if outcome not in OUTCOMES.get(kind, ("",)):
        logger.warning("blackbox: an event (%s) with outcome %r, which that kind has not, was not written", kind, outcome)
        return None
    event = {"entry": waiting.new_entry(), "kind": str(kind), "at": time.time(), "ref": str(ref),
             "summary": str(summary)[:300], "agent": str(agent), "instance": str(instance)[:200],
             "outcome": outcome}
    try:
        folder().mkdir(parents=True, exist_ok=True)
        with file_lock(folder() / "lock", timeout_s=LOCK_SECONDS) as held:
            written = _write(event) if held else []
        if written:
            return written[0]
        reason = "older kept events go first" if held else "the event log stayed locked"
    except OSError as failure:
        reason = str(failure)
    _keep(event, reason)
    return None


def _keep(event: dict, reason: str) -> None:
    """Keep *event* for the next holder of the lock; one that can not be kept is counted and logged, never silent."""
    try:
        waiting.keep(folder(), event)
        logger.info("blackbox: an event (%s %s) waits to be written: %s", event["kind"], event["ref"], reason)
    except OSError as failure:
        with _lost_lock:
            _lost[event["kind"]] += 1
            count = _lost[event["kind"]]
        logger.warning("blackbox: an event (%s %s) is LOST, %d of its kind in this process: %s; it could not be kept: %s",
                       event["kind"], event["ref"], count, reason, failure)


def _write_kept() -> None:
    """Put the kept events in the log for a reader, when the lock is free now. When it is held they wait on: the head
    the reader is given is before them, so its cursor still leads to them. WHY it never waits: while a stuck program
    holds the lock, every read would pay for it."""
    if not waiting.kept_names(folder()):
        return
    try:
        with file_lock(folder() / "lock", blocking=False) as held:
            if held:
                _write()
    except OSError as failure:
        logger.warning("blackbox: the events kept for the log could not be written yet: %s", failure)


def _public(row: dict) -> dict:
    return {name: row.get(name) for name in ("cursor", "kind", "at", "ref", "summary", "agent", "outcome")}


def after(cursor: str, *, kinds: Iterable[str] = (), limit: int = 500, agent: Optional[str] = None,
          instance: Optional[str] = None) -> Page:
    """The events after *cursor* (``""``: the oldest kept; ``"now"``: none, and the head), at most *limit*; a gap
    first when *cursor*'s place was trimmed or its epoch is gone. *agent*: only that agent's events; *instance*: only
    that instance's (an event with no instance is no instance's). Raises ``query_values.BadQueryValue`` (naming
    ``cursor``) when *cursor*'s sequence is not ASCII digits: a cursor no page answered."""
    _write_kept()
    epoch, head = _read_head()
    if cursor == "now":
        return Page([], f"{epoch}.{head}")
    rows = [row for row in read_jsonl(folder() / "log.jsonl") if row.get("epoch") == epoch]
    cursor_epoch, _, seq_text = cursor.partition(".")
    # WHY query_values: "²".isdigit() is True and int("²") raises; a sequence that is not ASCII digits is a
    # BadQueryValue naming the cursor (the v1 route's 400), never a 500 for the agent that sent it
    start, gap = query_values.whole_value(seq_text, "cursor") or 0, None
    oldest = rows[0]["seq"] if rows else head + 1
    if cursor and cursor_epoch != epoch:
        start, gap = 0, (cursor, f"{epoch}.0")
    elif start < oldest - 1:
        start, gap = oldest - 1, (cursor or f"{epoch}.0", f"{epoch}.{oldest - 1}")
    wanted = set(kinds)
    items = [_public(row) for row in rows if row["seq"] > start and (not wanted or row["kind"] in wanted)
             and (agent is None or row.get("agent") == agent)
             and (instance is None or (bool(instance) and row.get("instance") == instance))][:limit]
    if gap:
        items.insert(0, {"cursor": gap[1], "kind": "gap", "at": time.time(), "ref": "", "agent": "",
                         "summary": "events behind this cursor can no longer be read", "gap_from": gap[0],
                         "gap_to": gap[1]})
    newest = max(head, rows[-1]["seq"]) if rows else head   # the rows are read after the head: one may be newer
    last = items[-1]["cursor"] if items and len(items) >= limit else f"{epoch}.{newest}"
    return Page(items, last)


def stamp() -> Any:
    """What changes when an event is added or kept (for a reader waiting for the next one). Take it BEFORE
    :func:`after`: an event that comes between the two then shows as a change. WHY the head's (epoch, seq), never
    its mtime: Linux stamps a file's times from a coarse clock, so two heads written within one tick kept the same
    mtime and a reader waited on past the event (BB-PENDING-55f51a); every event raises the seq."""
    kept = waiting.kept_names(folder())   # their names: one that can not be written for long must not wake it each time
    return _saved_head(), kept


__all__ = ["KINDS", "MAX_EVENTS", "OUTCOMES", "TRIM_EVERY", "Page", "after", "emit", "folder", "stamp"]
