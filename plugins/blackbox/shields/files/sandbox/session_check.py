"""Is an agent that just started a session really inside Blackbox's sandbox? Asked by the dashboard, outside every
sandbox, about the process holding the hook event's connection (DEC-265's guard; security review H3).

For an agent the person sandboxes (``layout.chosen``): the OS is asked (``platform.process_is_sandboxed``); only
SANDBOXED passes (LES-159). NOT_SANDBOXED is recorded HIGH, COULD_NOT_TELL medium (no process named, the process gone,
an OS that can not ask); either refuses that session's tool calls while Block mode is on (:func:`refusal`, read by the
hook judge), and is recorded only in Audit. An agent the person does not sandbox is not checked. Sessions are kept in
memory (a restarted dashboard asks again at the next start); the records are kept for File Shield's alerts.

Usage::

    check("claude-code", "s-1", pid)    # SandboxCheck, or None when the agent is not sandboxed by the person
    refusal("claude-code", "s-1")       # the finding that refuses its tool calls in Block mode, else None
    refusal("claude-code", "s-2", (pid, started))   # the same for a copy Blackbox can not place, by its process
    records()                           # [{"ts", "agent", "session", "answer"}], newest first
"""

from __future__ import annotations

import json
import threading
import time
from collections import OrderedDict
from typing import Any, Optional

from ....detection import Finding
from ....kernel.bounded_files import atomic_write
from ....kernel.config import load_blackbox_config
from .. import mode as mode_module
from . import platform, profiles
from .layout import chosen, home
from .platform import SandboxCheck
from .platform.sandbox_check import START_TOLERANCE_SECONDS

FINDING = "agent-outside-sandbox"
#: How many sessions are remembered, and records kept.
MAX_SESSIONS, MAX_RECORDS = 1000, 50
ADVICE = ("Blackbox could not confirm that this AI agent runs inside its sandbox, so in Block mode its actions are "
          "refused. Start it again from a new terminal window, so Blackbox's launcher starts it inside the sandbox.")
_lock = threading.Lock()
_outside: OrderedDict[tuple[str, str], SandboxCheck] = OrderedDict()
#: The agent processes the OS showed inside the sandbox: (agent, pid) to when it started. WHY by process: a copy Blackbox can not
#: place chooses its session id, so another copy outside the sandbox could name this one's (BB-057); a process can not
#: choose its pid and start time, and can not leave the sandbox.
_inside: OrderedDict[tuple[str, int], float] = OrderedDict()


def check(agent: str, session: str, pid: int, started: Optional[float] = None) -> Optional[SandboxCheck]:
    """The OS's answer for *agent*'s session *session* (its process *pid*, from the connection, and when it *started*,
    read while the hook's request was open — K8; looked up now when not given), recorded when it is not SANDBOXED;
    None when the person does not sandbox *agent* (or the sandbox is unavailable here)."""
    if not agent or agent not in chosen(mode_module.current()) or platform.unavailable() is not None:
        return None
    # The OS is asked with every profile digest rendered for this agent, the replaced ones too (BB-399), and the start time it saw (BB-110: without
    # them every answer is COULD_NOT_TELL, which Block mode refuses); a process whose start can not be read is not asked.
    started = started if started is not None else (platform.process_started(pid) if pid > 0 else None)
    answer = SandboxCheck.COULD_NOT_TELL if started is None else \
        platform.process_is_sandboxed(pid, digests=profiles.known_digests(agent), started=started)
    with _lock:
        _inside.pop((agent, pid), None)
        if answer.sandboxed and started is not None:
            _outside.pop((agent, session), None)
            _inside[(agent, pid)] = started
            while len(_inside) > MAX_SESSIONS:
                _inside.popitem(last=False)
            return answer
        _outside[(agent, session)] = answer
        while len(_outside) > MAX_SESSIONS:
            _outside.popitem(last=False)
    _record(agent, session, answer)
    return answer


def refusal(agent: str, session: str, unplaced_copy: Optional[tuple[int, float]] = None) -> Optional[dict[str, Any]]:
    """The finding that refuses a tool call of *agent*'s session *session* — only in Block mode, and only for a session
    :func:`check` did not find SANDBOXED; None otherwise. *unplaced_copy*: the process ``(pid, started)`` of a
    program that is not the install Blackbox recorded: outside the sandbox, whatever its session's answer, unless the OS showed
    that very process inside (an agent the person sandboxes)."""
    with _lock:
        answer = _outside.get((agent, session))
        inside = _inside.get((agent, unplaced_copy[0])) if unplaced_copy else None
    if unplaced_copy and inside is not None and abs(inside - unplaced_copy[1]) <= START_TOLERANCE_SECONDS:
        return None
    if unplaced_copy and agent in chosen(mode_module.current()) and platform.unavailable() is None:
        answer = SandboxCheck.NOT_SANDBOXED
    if answer is None or not load_blackbox_config().block_enabled:
        return None
    severity = "high" if answer is SandboxCheck.NOT_SANDBOXED else "medium"
    return Finding(identifier=f"fileaccess:sandbox:{FINDING}", category="fileaccess", severity=severity,
                   title="This AI agent is not proven to run inside Blackbox's sandbox", advice=ADVICE, matched=FINDING,
                   evidence=answer.value, confirmed=True, source="custom", fields={}).to_dict()


def _records_path():
    return home() / "outside-sandbox.json"


def _record(agent: str, session: str, answer: SandboxCheck) -> None:
    row = {"ts": time.time(), "agent": agent, "session": session, "answer": answer.value}
    atomic_write(_records_path(), json.dumps(([row] + records())[:MAX_RECORDS]), mode=0o600)


def records() -> list[dict[str, Any]]:
    """The sessions found outside the sandbox, or not proven in, newest first."""
    try:
        rows = json.loads(_records_path().read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return []
    return [row for row in rows if isinstance(row, dict) and row.get("answer")] if isinstance(rows, list) else []


def reset() -> None:
    """Tests: forget the sessions."""
    with _lock:
        _outside.clear()
        _inside.clear()


__all__ = ["ADVICE", "FINDING", "check", "records", "refusal", "reset"]
