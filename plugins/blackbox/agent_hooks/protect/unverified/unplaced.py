"""A copy of an agent Blackbox can not place: the hook runner that sent the event is Blackbox's and an agent process ran it,
but that program is not the agent's own install as Blackbox recorded it (BB-057: Claude Code inside VS Code runs the
extension's own copy, ``~/.vscode/extensions/anthropic.claude-code-…/resources/native-binary/claude``).

It is judged and recorded always and, when the person sandboxes that agent, refused in Block (DEC-427) unless the OS
showed its process inside Blackbox's sandbox (``shields.files.sandbox.session_check``). It is never trusted as the agent (LES-PENDING-40aed5; any program can be named ``claude``), so
:func:`apart` gives its event a session of its own — it can not end, refuse or mark a real one — and takes back its word
that it is sandboxed; :func:`remember` counts it apart from the agent's proven events, and :func:`recent` is what the status
says instead of "connected".

Usage::

    event = apart(event, (4242, 1766.5))            # the event as the judge and the record take it
    remember(agent_state, now)                      # events._remember, in place of the proven counts
    recent(agent_state, "Claude Code", 900)         # the status detail, "" when none came in that many seconds
"""

from __future__ import annotations

import time
from typing import Any, Mapping

#: The event field (its process, ``(pid, started)`` as the system gave them) and the audit detail (true) of such a copy.
FIELD = "unplaced_copy"
#: The agent state's own count of them.
_STATE = "unplaced"
_SESSION = "unplaced-copy:"


def apart(event: Mapping[str, Any], process: tuple[int, float]) -> dict[str, Any]:
    """*event* of such a copy's *process*: in a session of its own, its word that it is sandboxed taken back."""
    return {**event, FIELD: process, "session": _SESSION + str(event.get("session") or ""), "sandboxed": False, "sandbox_profile": ""}


def own_session(event: Mapping[str, Any]) -> str:
    """The session *event*'s agent named, whether or not :func:`apart` moved the event to one of its own."""
    session = str(event.get("session") or "")
    return session.removeprefix(_SESSION) if FIELD in event else session


def remember(agent: dict[str, Any], now: float) -> None:
    """Count one such event in *agent*'s state row (never its ``last_event`` or ``events``)."""
    row = agent.get(_STATE) if isinstance(agent.get(_STATE), dict) else {}
    agent[_STATE] = {"last": now, "events": int(row.get("events", 0)) + 1}


def recent(agent: Mapping[str, Any], name: str, seconds: float) -> str:
    """What the status says of *name* when such a copy ran in the last *seconds*, else ""."""
    row = agent.get(_STATE)
    if not isinstance(row, dict) or time.time() - float(row.get("last") or 0) >= seconds:
        return ""
    return (f"A copy of {name} that Blackbox does not know (one an editor or an app brings along) ran. Its actions "
            f"are checked and recorded. While {name} is set to run in the sandbox, Block mode refuses them unless it runs inside it. "
            "Start it from a new terminal window instead.")


__all__ = ["FIELD", "apart", "own_session", "recent", "remember"]
