"""Every Blackbox sandbox refusal the system protection helper reports live (G21.1; LOOP-001 cycle
39): the plugin's side of ``sandbox_refusal``.

The macOS helper reads each refusal a Blackbox profile tags (``blackbox:<kind>:<launch>``) from the
kernel's log and, once the watch-plan announces the kind (``api.watch_plan`` ``event_kinds``,
LES-226), posts it in the signed file-report as
``{"kind": "sandbox_refusal", "ts", "program", "pid", "refused": <kind label>, "path" | "host"}``.
Before, only a refusal inside a protected item reached the dashboard (``denied``). A refused internet
connection, keychain lookup, session socket or clipboard read was seen only in the log afterwards.

Each is checked (a bad one is dropped and counted, never failing the batch) and recorded as a
``sandbox_deny`` audit record on the agent its pid belongs to now (as ``denied`` is, KI-598). The
HELPER leaves out every refusal its protected-paths stream reads (it alone knows which paths that
is: watching on, the path existing, within its first 64), so one that arrives here is reported by
nothing else: inside a protected item it is recorded as File Shield's hit, of a file kept closed
for Blackbox as self-protection tamper, otherwise by its kind. The same refusal again within a
minute is a repeat, counted — by when each happened: the helper keeps what the dashboard could not take and
delivers it later, together. What it could not keep it says too (:mod:`.refusal_gaps`).

Usage::

    refusals.record(events, mode, owner_of_pid=tracker)   # answers how many were recorded
"""

from __future__ import annotations

import json
import logging
import re
import threading
import time
from typing import Any, Callable, Mapping, Optional, Sequence

from ..contract import ShieldMode
from . import refusal_gaps

#: The event kinds the helper sends, and the plan announces: a refusal, and how many refusals of one
#: label it held back over its budgets, repeats first (``{"refused": label, "count": n}``).
SANDBOX_REFUSAL = "sandbox_refusal"
SANDBOX_REFUSAL_HELD = "sandbox_refusal_held"
KINDS = (SANDBOX_REFUSAL, SANDBOX_REFUSAL_HELD, *refusal_gaps.KINDS)
#: The same refusal (pid, kind, target) again within this many seconds is a repeat: counted, not
#: recorded again (cycle 39 review: each refusal was an audit and protection-log entry).
REPEAT_SECONDS = 60
#: Most repeats remembered at once (the oldest are forgotten first).
MAX_REMEMBERED = 512
#: How often, at most, one label's held-back count becomes an audit record (a summary of the total).
HELD_EVERY_SECONDS = 60
#: A refusal's kind label, as the profile tags it (``sbpl.tagged``): lowercase words and dashes.
_LABEL = re.compile(r"[a-z][a-z-]{0,31}")
MAX_TARGET_CHARS = 1024
logger = logging.getLogger(__name__)
#: Refusals dropped as malformed, counted for the log (never silently).
dropped = 0
#: Repeats of a recorded refusal within :data:`REPEAT_SECONDS`, counted.
repeats = 0
#: Held-back refusals per label, as the helper reported them (running totals).
held_back: dict[str, int] = {}
_seen: dict[tuple[int, str, str, str], float] = {}
_held_said: dict[str, float] = {}
_held_state = {"loaded": False}
_lock = threading.Lock()   # file reports may arrive on more than one request thread


def _checked(event: Any, now: float) -> Optional[tuple[str, str, str, str, int, float]]:
    """``(refused, path, host, program, pid, ts)``, or None for a malformed refusal."""
    from .changes import MAX_PROGRAM_CHARS, _pid_of
    if not isinstance(event, dict):
        return None
    refused, path, host = event.get("refused"), event.get("path", ""), event.get("host", "")
    program, ts = event.get("program", ""), event.get("ts", int(now))
    if not isinstance(refused, str) or not _LABEL.fullmatch(refused):
        return None
    if not isinstance(path, str) or (path and not path.startswith("/")) or len(path) > MAX_TARGET_CHARS or "\x00" in path:
        return None
    if not isinstance(host, str) or len(host) > MAX_TARGET_CHARS or any(ord(c) < 32 for c in host):
        return None
    if not isinstance(program, str) or len(program) > MAX_PROGRAM_CHARS or "\x00" in program:
        return None
    if type(ts) is not int or not 0 <= ts <= 4_102_444_800:
        return None
    return refused, path, host, program, _pid_of(event), float(min(ts, now))


def _finding(refused: str, target: str, program: str, own: str, mode: ShieldMode, self_protected: Sequence[str]) -> Any:
    """What one refusal of *target* (a path, an address, or "") is recorded as: of a file kept closed for Blackbox
    (*self_protected*) or inside a protected item, as the denied stream records it; else by its kind, marked when it is
    agent *own*'s own look at its start."""
    from .changes import PROTECTED, _inside_any, _scope
    from .protect import sandbox_hit, sandbox_refusal_hit, sandbox_self_hit
    is_path = target.startswith("/")
    if is_path and _inside_any(target, self_protected):
        return sandbox_self_hit(target, program)
    scope = _scope(target, mode) if is_path else None
    if scope is not None and scope[1] == PROTECTED:
        return sandbox_hit(scope[0], target, program)
    return sandbox_refusal_hit(refused, target, program, own)


def record(events: Sequence[Any], mode: ShieldMode, now: Optional[float] = None,
           owner_of_pid: Optional[Callable[[int], Any]] = None, self_protected: Sequence[str] = ()) -> int:
    """Records each well-formed refusal of *events* that is not a repeat (answers how many); takes the
    held-back counts. One inside a protected item, or of a file kept closed for Blackbox
    (*self_protected*), is recorded as that hit: the helper sends it here only when its own
    protected-paths stream does not read that path."""
    global dropped, repeats
    from ... import audit
    from .changes import _late, _owned, _owner
    from .protect import SANDBOX_AGENT
    from .sandbox import own_start
    now = time.time() if now is None else now
    recorded = 0
    for event in events:
        if isinstance(event, dict) and event.get("kind") == SANDBOX_REFUSAL_HELD:
            _take_held(event, now)
            continue
        if isinstance(event, dict) and event.get("kind") in refusal_gaps.KINDS:
            if not refusal_gaps.record(event, now):
                with _lock:
                    dropped += 1
                logger.warning("a report of missing sandbox refusals was malformed and dropped (%d so far)", dropped)
            continue
        checked = _checked(event, now)
        with _lock:
            if checked is None:
                dropped += 1
                logger.warning("a sandbox refusal from the helper was malformed and dropped (%d so far)", dropped)
                continue
            refused, path, host, program, pid, ts = checked
            # An agent's own look at its start is not told, so what follows it is no repeat of it (BB-401).
            own = own_start.looked_for_by(program, path or host, ts)
            key = (pid, refused, path or host, own)
            # A late one older than the last recorded was delivered before (its answer was lost); a live one is
            # older only when the clock was set back, and is news.
            if key in _seen and (abs(ts - _seen[key]) < REPEAT_SECONDS or (ts < _seen[key] and _late(ts, now))):
                repeats += 1
                continue
            _seen[key] = ts
            while len(_seen) > MAX_REMEMBERED:
                _seen.pop(next(iter(_seen)))
        finding = _finding(refused, path or host, program, own, mode, self_protected)
        audit.record_for(SANDBOX_AGENT, event="sandbox_deny", findings=[finding.to_dict()],
                         detail={"decision": "block", "tool_name": program or "program",
                                 "tool_call_id": f"sandbox-refusal:{ts:.0f}:{pid}:{refused}", **_owned(_owner(owner_of_pid, pid, ts, now))}, at=ts)
        recorded += 1
    return recorded


def _take_held(event: Mapping[str, Any], now: float) -> None:
    """Adds a held-back count to :data:`held_back` (kept across restarts, File Shield's card shows it)
    and, at most once a minute per label, writes ONE ``sandbox_deny`` summary record ("312 internet
    refusals held back"), so a flood reaches the person, never only a log line (the review)."""
    global dropped
    from ... import audit
    from .protect import SANDBOX_AGENT, sandbox_held_hit
    label, count = event.get("refused"), event.get("count")
    if not isinstance(label, str) or not _LABEL.fullmatch(label) or type(count) is not int or not 0 < count <= 10**9:
        with _lock:
            dropped += 1
        return
    with _lock:
        _load_held()
        held_back[label] = held_back.get(label, 0) + count
        total, say = held_back[label], now - _held_said.get(label, -HELD_EVERY_SECONDS) >= HELD_EVERY_SECONDS
        if say:
            _held_said[label] = now
        _save_held()
    if say:
        logger.warning("the helper held back %d %s sandbox refusal(s) over its budget so far", total, label)
        audit.record_for(SANDBOX_AGENT, event="sandbox_deny", findings=[sandbox_held_hit(label, total).to_dict()],
                         detail={"decision": "block", "tool_name": "sandbox", "tool_call_id": f"sandbox-held:{now:.0f}:{label}"})


def _held_path() -> Any:
    from ...kernel import constants
    return constants.blackbox_home() / "file-shield" / "refusals-held.json"


def _load_held() -> None:
    """Reads the saved counts once (a damaged or missing file starts at zero, never refuses)."""
    if _held_state["loaded"]:
        return
    _held_state["loaded"] = True
    from ...kernel.bounded_files import read_small_text
    try:
        saved = json.loads(read_small_text(str(_held_path()), 64 * 1024, nofollow=True) or "{}")
    except ValueError:
        saved = {}
    for label, count in (saved.items() if isinstance(saved, dict) else ()):
        if isinstance(label, str) and _LABEL.fullmatch(label) and type(count) is int and count > 0:
            held_back[label] = held_back.get(label, 0) + count


def _save_held() -> None:
    """Saves the 64 largest counts. A failed write (a full disk, a folder that can not be written) is
    logged and the in-memory total kept: bookkeeping never fails the batch that carries real refusals
    and changes (LES-PENDING-d0a9dd, the review)."""
    from ...kernel.bounded_files import atomic_write
    largest = dict(sorted(held_back.items(), key=lambda pair: -pair[1])[:64])
    try:
        atomic_write(_held_path(), json.dumps(largest, separators=(",", ":")), mode=0o600)
    except OSError as error:
        logger.warning("the held-back refusal counts could not be saved (%s); kept in memory", error)


def held_counts() -> dict[str, int]:
    """The refusals held back per label so far (File Shield's card)."""
    with _lock:
        _load_held()
        return dict(held_back)


__all__ = ["KINDS", "SANDBOX_REFUSAL", "SANDBOX_REFUSAL_HELD", "held_back", "held_counts", "record"]
