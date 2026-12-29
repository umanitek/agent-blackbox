"""The answers given to the agents' tool calls, so one call reported twice is answered and recorded once (KI-551).

Usage::

    call = call_of(event)                    # None: it names no id, so nothing tells a repeat from a new call
    answered_before(session, call)           # the first answer, None when it was not asked before
    note_answer(session, call, answer)
"""

from __future__ import annotations

import hashlib
import json
import threading
from collections import OrderedDict
from typing import Any, Mapping

_lock = threading.Lock()

#: How many sessions' answered calls are remembered (the least recently active go first), and
#: how many calls per session.
MAX_ANSWERED_SESSIONS = 256
MAX_ANSWERED_PER_SESSION = 256
#: One call: its agent's id for it, the event, and the digest of what is judged (:func:`call_of`).
Call = tuple[str, str, str]
#: ``session`` → :data:`Call` → the answer. WHY: an agent can report ONE
#: call through two hook forms (Cline's hook script and its SDK plugin; OpenCode's two plugin
#: files) or send the same event twice; the repeat gets the first answer and is not recorded or
#: counted again (KI-551). Keyed per session on the agent's OWN call id, with no time limit — the
#: same id with the same content is the same call however late it comes — and bounded per session and in sessions, so
#: a busy session cannot push another session's calls out.
_answered: OrderedDict[str, OrderedDict[Call, dict[str, Any]]] = OrderedDict()
#: The fields of an event its verdict is made from.
_JUDGED_FIELDS = ("tool_name", "args", "cwd", "text", "sandboxed", "sandbox_profile")


def call_of(event: Mapping[str, Any]) -> Call | None:
    """The call a tool *event* (``events.validate``'s) is about; None when it names no id. WHY its content too: the id is the
    agent's to write, and a call that reuses one must get its own verdict, never the answer to another command."""
    if not event["tool_call_id"] or event["event"] not in ("pre_tool", "post_tool"):
        return None
    judged = json.dumps([event[name] for name in _JUDGED_FIELDS], sort_keys=True, default=str)
    return event["tool_call_id"], event["event"], hashlib.sha256(judged.encode("utf-8")).hexdigest()


def answered_before(session: str, call: Call) -> dict[str, Any] | None:
    with _lock:
        calls = _answered.get(session)
        return dict(calls[call]) if calls is not None and call in calls else None


def note_answer(session: str, call: Call, answer: Mapping[str, Any]) -> None:
    with _lock:
        calls = _answered.setdefault(session, OrderedDict())
        _answered.move_to_end(session)
        calls[call] = dict(answer)
        while len(calls) > MAX_ANSWERED_PER_SESSION:
            calls.popitem(last=False)
        while len(_answered) > MAX_ANSWERED_SESSIONS:
            _answered.popitem(last=False)


def forget_answer(session: str, call: Call) -> None:
    with _lock:
        _answered.get(session, {}).pop(call, None)


__all__ = ["MAX_ANSWERED_PER_SESSION", "MAX_ANSWERED_SESSIONS", "Call", "answered_before", "call_of", "forget_answer", "note_answer"]
