"""An agent session's start, told to whoever listens (the PATH-block guard, the sandbox check), and the refusal of a
session's tool calls that check may set (DEC-265's guard; security review H3, K8).

The hook process that reports a start is short-lived, so the session is judged by the AGENT process the hook belongs
to (inside the same sandbox, alive for the session), found through the hook while its request is still open
(:func:`started`, on the answer path), never after the answer on the recorder thread, where the hook may be gone. The
listeners then run on the recorder thread, off the hook's answer. This package never imports what listens: the
composer wires it (``on_session_start``, ``refuse_sessions_with``).

Pattern: **Observer**.

Usage::

    on_session_start(lambda begun: ...)              # begun: SessionStart(agent, session, pid, started)
    refuse_sessions_with(lambda agent, session, unplaced_copy: finding_or_None)
    started(agent, session, sender)                  # events.answer_event, on a session start
    refusal(agent, session, unplaced_copy)           # events._verdict, on each pre-tool call
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Optional

from .asker import session_process


@dataclass(frozen=True)
class SessionStart:
    """An agent session that started: its *agent* id and *session* id, and the agent process the reporting hook belongs
    to — *pid* and its *started* time, found while the hook's request was still open; 0 / None when they could not be
    read."""

    agent: str
    session: str
    pid: int
    started: Optional[float]


#: Called with a :class:`SessionStart` after an agent session starts, on the recorder thread: off the answer.
SessionStartListener = Callable[[SessionStart], None]
_listeners: list[SessionStartListener] = []
#: ``(agent, session, an unplaced copy's process)`` → the finding that refuses the session's tool calls, or None.
SessionRefusal = Callable[[str, str, Optional[tuple[int, float]]], Optional[dict[str, Any]]]
#: What gives it, set by the composer.
_refusal: Optional[SessionRefusal] = None


def on_session_start(listener: SessionStartListener) -> None:
    """Registers *listener* for every agent session start a hook reports (once per listener)."""
    if listener not in _listeners:
        _listeners.append(listener)


def refuse_sessions_with(refusal: SessionRefusal) -> None:
    """Sets what refuses a session's tool calls (the session-start sandbox check)."""
    global _refusal
    _refusal = refusal


def started(agent: str, session: str, sender: Any) -> None:
    """A session start: its agent process named NOW, through the hook while its request is open, then every listener
    on the recorder thread."""
    if not _listeners:
        return
    from ..protect import recorder   # the recorder thread the hook events use (lazy: protect imports this package)
    pid, when = session_process(sender, agent)
    begun = SessionStart(agent, session, pid, when)
    for listener in _listeners:
        recorder.submit(lambda each=listener: each(begun))


def refusal(agent: str, session: str, unplaced_copy: Optional[tuple[int, float]] = None) -> Optional[dict[str, Any]]:
    """The finding that refuses *agent*'s session *session*'s tool calls now, or None. *unplaced_copy*: its
    process ``(pid, started)`` when its program is not the install Blackbox recorded: refused unless the OS showed THAT
    process inside the sandbox (BB-057)."""
    return _refusal(agent, session, unplaced_copy) if _refusal is not None else None


__all__ = ["SessionStart", "SessionStartListener", "on_session_start", "refusal", "refuse_sessions_with", "started"]
