"""Calls the engine answered at or after the moment their hook stopped waiting: what is recorded is what became of the call.

WHY (Linux live round, four agents at once on two CPUs): the engine's "allow" came after the hook had given up, judged the
call itself or refused it, and left its own record. The engine had recorded its answer by then, so the hook's record was
dropped as a repeat: 8 of 10 refused calls stood in the audit as "allow".

A note in the spool is any program's to write, so a note about a call the engine was asked about counts only when it is signed
with the one-time key that call's hook sent over its own proven connection (``answers.note_signature``): a forged "refused"
neither replaces nor joins what the engine recorded. An agent can run its own hook again for a call that already ran, and that
hook signs too: so a key counts only when it came before the first hook's question was answered (:func:`asked`). A note about a
call the engine was not asked about waits for that question (``spool.waiting``), then is recorded marked ``NOT_VERIFIED``.

So such an answer is HELD, not recorded. The hook's record settles the call when it comes (``spool.replay``). When none comes
by :data:`SETTLE_SECONDS` after the hook's limit, no agent waits any more, and the engine's own outcome is recorded: an
event is never lost to the wait. Held in memory only, as an event that waits for the recorder is.

Usage::

    late_calls.asked(event, key)                      # the engine, asked over the hook's proven connection
    late_calls.hold(judged) or recorder.submit(...)   # the engine, once it answered
    late_calls.signed(event, entry)                   # a note: True the hook's own, False not, None never asked here
    held = late_calls.settle(event, own=True)         # the hook's own note came: what the engine had judged, or None
    late_calls.settled(event, own=True)               # a note of that call came before
    for judged in late_calls.due():                   # after a replay: the held ones no note came for
        late_calls.done(judged)                       # each once it is handed to the recorder
"""

from __future__ import annotations

import hmac
import threading
import time
from collections import OrderedDict
from typing import TYPE_CHECKING, Any, Mapping, Optional

from .... import audit
from ....kernel.agent_hosts import session_key
from ..answers import SIGNATURE, note_signature
from ..judge_here import TIMEOUT_SECONDS
from ..unverified import unplaced

if TYPE_CHECKING:
    from ..events import Judged

#: An answer this close to the hook's limit may reach it too late: on a busy machine the bytes wait too.
HOLD_MARGIN_SECONDS = 1.0
#: How long after its limit a hook can still leave its record: every agent has stopped waiting for it by then
#: (``kernel.agent_hosts.HOOK_WAIT_SECONDS`` from its start, 6 s after this limit).
SETTLE_SECONDS = 8.0
#: The most calls held, and the most settled ones remembered; past it the oldest held is due at once.
MAX_CALLS = 1000

_Key = tuple[str, str, str, str]
_lock = threading.Lock()
_held: OrderedDict[_Key, Judged] = OrderedDict()
#: The calls a note was recorded for: whether it was the hook's own.
_settled: OrderedDict[_Key, bool] = OrderedDict()
#: The keys the hooks of a call sent (an agent can report one call through two hook forms), and until when another one
#: is taken (0: no more), for the newest calls.
_keys: OrderedDict[_Key, tuple[tuple[str, ...], float]] = OrderedDict()
MAX_KEYS_PER_CALL = 4


def _key(event: Mapping[str, Any]) -> _Key:
    """The call as the audit writes it (its session's key, its id cleaned), so two spellings of one row are one call."""
    session = session_key(event["agent"], unplaced.own_session(event), str(event.get("cwd") or ""))
    return event["agent"], session, audit.redact({"id": event["tool_call_id"]})["id"], event["event"]


def same_call(one: Mapping[str, Any], other: Mapping[str, Any]) -> bool:
    """Whether two events are of one call."""
    return _key(one) == _key(other)


def asked(event: Mapping[str, Any], key: Any) -> None:
    """The engine is asked about *event*'s call by its own hook, which signs a note about it with *key* (a hook older than
    these keys sends none). The FIRST keys stay; another is taken only while the first hook still waits for its answer, as a
    second hook form of one call asks: a hook run again later is not that call's."""
    if not event["tool_call_id"]:
        return
    now, own = time.time(), (key,) if isinstance(key, str) and 16 <= len(key) <= 64 else ()
    with _lock:
        keys, until = _keys.get(_key(event), ((), min(event.get("answer_by") or now + TIMEOUT_SECONDS, now + TIMEOUT_SECONDS)))
        if _key(event) not in _keys or now < until:
            _keys[_key(event)] = (*keys, *own)[:MAX_KEYS_PER_CALL], until
        while len(_keys) > MAX_CALLS:
            _keys.popitem(last=False)


def signed(event: Mapping[str, Any], entry: dict[str, Any]) -> Optional[bool]:
    """Whether the hook of *event*'s call wrote the spooled note *entry*; None when the engine was not asked about it."""
    with _lock:
        keys, _until = _keys.get(_key(event), ((), 0.0))
    if not keys:
        return None
    said = str(entry.get(SIGNATURE) or "").encode("utf-8", "replace")
    return any(hmac.compare_digest(note_signature(key, entry).encode("ascii"), said) for key in keys)


def hold(judged: Judged) -> bool:
    """Whether *judged* is not to be recorded now: held, or settled already by the hook's own record."""
    event = judged.event
    if not event["tool_call_id"] or not event["answer_by"] or time.time() <= event["answer_by"] - HOLD_MARGIN_SECONDS:
        with _lock:
            if _key(event) in _keys:   # answered in time: its hook waits no more
                _keys[_key(event)] = _keys[_key(event)][0], 0.0
        return False
    with _lock:
        if not _settled.get(_key(event)):
            _held[_key(event)] = judged
    return True


def settle(event: Mapping[str, Any], own: bool) -> Optional[Judged]:
    """A note about *event*'s call is recorded. The hook's *own* one: what the engine held for it is answered (None:
    nothing) and held no more. Any other settles nothing for the engine: a program could have left it."""
    if not event["tool_call_id"]:
        return None
    with _lock:
        _settled[_key(event)] = own or _settled.get(_key(event), False)
        while len(_settled) > MAX_CALLS:
            _settled.popitem(last=False)
        return _held.pop(_key(event), None) if own else None


def settled(event: Mapping[str, Any], own: bool) -> bool:
    """Whether a note as good as this one (*own*: signed by the hook) was recorded for the call before."""
    with _lock:
        return _settled.get(_key(event), False) if own else _key(event) in _settled


def due() -> list[Judged]:
    """The held calls no record came for in time, oldest first. Each stays held until :func:`done`: one that can not be
    recorded now is due again at the next look."""
    now = time.time()
    with _lock:
        extra = len(_held) - MAX_CALLS
        keys = [key for place, (key, judged) in enumerate(_held.items())
                if place < extra or now > judged.event["answer_by"] + SETTLE_SECONDS]
        return [_held[key] for key in keys]


def done(judged: Judged) -> None:
    """*judged* is recorded, or handed to the recorder: held no more."""
    with _lock:
        if _held.get(_key(judged.event)) is judged:
            del _held[_key(judged.event)]


def reset() -> None:
    """Forget every call (tests)."""
    with _lock:
        _held.clear()
        _settled.clear()
        _keys.clear()


__all__ = ["HOLD_MARGIN_SECONDS", "MAX_CALLS", "SETTLE_SECONDS", "asked", "done", "due", "hold", "reset", "same_call", "settle", "settled", "signed"]
