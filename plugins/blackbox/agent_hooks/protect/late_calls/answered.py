"""The answers given to the agents' tool calls, so one call reported twice is answered and recorded once (KI-551).

Split out of :mod:`..events` (a move only).

Usage::

    answered_before(session, (call_id, event))      # the first answer, None when it was not asked before
    note_answer(session, (call_id, event), answer)
"""

from __future__ import annotations

import threading
from collections import OrderedDict
from typing import Any, Mapping

_lock = threading.Lock()

#: How many sessions' answered calls are remembered (the least recently active go first), and
#: how many calls per session.
MAX_ANSWERED_SESSIONS = 256
MAX_ANSWERED_PER_SESSION = 256
#: ``session`` → ``(the agent's tool-call id, event)`` → the answer. WHY: an agent can report ONE
#: call through two hook forms (Cline's hook script and its SDK plugin; OpenCode's two plugin
#: files) or send the same event twice; the repeat gets the first answer and is not recorded or
#: counted again (KI-551). Keyed per session on the agent's OWN call id, with no time limit — the
#: same id is the same call however late it comes — and bounded per session and in sessions, so
#: a busy session cannot push another session's calls out.
_answered: OrderedDict[str, OrderedDict[tuple[str, str], dict[str, Any]]] = OrderedDict()


def answered_before(session: str, call: tuple[str, str]) -> dict[str, Any] | None:
    with _lock:
        calls = _answered.get(session)
        return dict(calls[call]) if calls is not None and call in calls else None


def note_answer(session: str, call: tuple[str, str], answer: Mapping[str, Any]) -> None:
    with _lock:
        calls = _answered.setdefault(session, OrderedDict())
        _answered.move_to_end(session)
        calls[call] = dict(answer)
        while len(calls) > MAX_ANSWERED_PER_SESSION:
            calls.popitem(last=False)
        while len(_answered) > MAX_ANSWERED_SESSIONS:
            _answered.popitem(last=False)


def forget_answer(session: str, call: tuple[str, str]) -> None:
    with _lock:
        _answered.get(session, {}).pop(call, None)


__all__ = ["MAX_ANSWERED_PER_SESSION", "MAX_ANSWERED_SESSIONS", "answered_before", "forget_answer", "note_answer"]
