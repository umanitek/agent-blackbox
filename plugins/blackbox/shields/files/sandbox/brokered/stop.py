"""Stopping a program for a sandboxed agent (sandbox permission ``stop-processes``, ask by default).

Inside the sandbox an agent may signal only what it started itself (the profile's ``(deny
signal)`` + ``same-sandbox``, in the never-list). When it tries to stop a process outside — a dev
server left running from yesterday, a program holding the port it needs — the kill fails, the hook
reads the refusal with the process id (``agent_hooks`` SIGNAL), and this broker takes it from there:
on "allow" Blackbox stops it at once; on "ask" the person is asked, and Blackbox stops it when they
allow it (once, or always for this agent here).

On Linux below 6.12 the sandbox is its own PID namespace, so a process outside is not even
visible: the agent's ``kill 8240`` answers "No such process" (``signal-unseen``, KI-687). The
broker then ASKS the person — even when the permission says allow — and only for a process of
theirs that runs outside: the number may have been one of the agent's own that already ended, and
outside it names someone else's program. The agent is told nothing either way (its note is the same
whether the process exists or not), so no process outside is revealed to it.

NEVER stopped, whatever the permission says (:func:`never`): process 1 and below, Blackbox itself
(this process, its parent, anything running Blackbox's plugin or from its home), the operating
system's own programs (``platform.is_system``, named by ``platform.SYSTEM_NAME``), another user's processes, and another AI agent. The check is made again by
``platform.terminate`` once it holds the process (a process id can be reused): what is judged is what is signalled. A process the person was ASKED about is stopped only while
it is still the same process — the same program, started at the same time (``ProcessFacts.path``
and ``.started``, remembered when asked): between the question and the answer its number may have
gone to another program of the person's (independent review 2026-11-26, finding 11).

Usage::

    on_refused(8240, "claude-code", "claude-code:ab12", "/Users/me/shop")
    act(request)      # the person allowed it: stop the process the request names
"""

from __future__ import annotations

import logging
import os
import threading
from typing import Optional

from ..... import audit
from .....kernel import constants
from .. import permissions, platform
from ..layout import CLI_AGENTS

PERMISSION = "stop-processes"
#: A kill of a process the agent could not see (``agent_hooks`` ``signal-unseen``): asked, never stopped at once.
UNSEEN_KIND = "signal-unseen"
_PLUGIN = os.path.realpath(os.path.join(os.path.dirname(__file__), "..", "..", "..", ".."))
logger = logging.getLogger(__name__)
#: The processes open stop requests name, as they were when asked: pid -> (program, start time).
MAX_REMEMBERED = 256
#: How many words of a command line are read for an agent's name (past the interpreter and its options).
AGENT_NAME_WORDS = 4
_asked: dict[int, tuple[str, str]] = {}
_asked_lock = threading.Lock()


def _identity(pid: int) -> Optional[tuple[str, str]]:
    facts = platform.describe(pid)
    return (facts.path, facts.started) if facts is not None else None


def _remember(pid: int) -> None:
    identity = _identity(pid)
    with _asked_lock:
        if identity is None:
            _asked.pop(pid, None)
            return
        if len(_asked) >= MAX_REMEMBERED and pid not in _asked:
            _asked.pop(next(iter(_asked)))   # the oldest question: its answer then stops nothing
        _asked[pid] = identity


def never(pid: int) -> str:
    """Why *pid* is never stopped for an agent ("" when it may be)."""
    if pid <= 1 or pid in (os.getpid(), os.getppid()):
        return f"it is part of {platform.SYSTEM_NAME} or of Blackbox"
    facts = platform.describe(pid)
    if facts is None:
        return "it is not running"
    if facts.uid != getattr(os, "getuid", lambda: -1)():
        return "it belongs to another user"
    if platform.is_system(facts.path):
        return f"it is part of {platform.SYSTEM_NAME}"
    own = (_PLUGIN, os.path.realpath(str(constants.blackbox_home())))
    if any(place in facts.args or facts.path.startswith(place) for place in own) or "blackbox" in os.path.basename(facts.path).lower():
        return "it is part of Blackbox"
    commands = {command for each in CLI_AGENTS.values() for command in each} | {"hermes"}
    # An agent run through an interpreter is named by a later word (``node /usr/bin/gemini``,
    # ``python3 …/bin/hermes``): the first few are read, not only the first.
    words = [os.path.basename(word) for word in facts.args.split()[:AGENT_NAME_WORDS]]
    if os.path.basename(facts.path) in commands or any(word in commands or os.path.splitext(word)[0] in commands for word in words):
        return "it is another AI agent"
    return ""


def _name(pid: int) -> str:
    facts = platform.describe(pid)
    return os.path.basename(facts.path) if facts is not None else "a program"


def _stop(pid: int, agent: str, folder: str, expected: Optional[tuple[str, str]] = None) -> bool:
    """Stops *pid* when it may be stopped and, given *expected*, is still the process the person
    was asked about. The platform asks once it holds the process (a pidfd on Linux), so the
    process judged is the one signalled. Nothing is recorded when the answer is no."""
    judged: list[bool] = []

    def may() -> bool:
        judged.append(not never(pid) and (expected is None or _identity(pid) == expected))
        return judged[-1]

    stopped = platform.terminate(pid, may)
    if judged == [False]:
        logger.info("blackbox: process %s may not be stopped, or is no longer the one the person was asked about", pid)
        return False
    audit.record_for(audit.SANDBOX_RECORDER, event="brokered_stop", workspace=folder,
                     detail={"pid": pid, "program": _name(pid), "agent": agent, "stopped": stopped})
    return stopped


def on_refused(pid: int, agent: str, instance: str, folder: str, unseen: bool = False) -> str:
    """The agent's kill of *pid* was refused: stop it now (allow), ask the person (ask), or nothing
    (block, or a process that is never stopped). *unseen*: the agent could not see the process (its
    own PID namespace) — asked even on allow, never stopped at once. Answers what happened:
    ``stopped`` / ``asked`` / ``refused``."""
    if pid <= 0 or never(pid):
        return "refused"
    mode = permissions.decide(PERMISSION, agent, folder)
    if mode is permissions.Mode.ALLOW and not unseen:
        return "stopped" if _stop(pid, agent, folder) else "refused"
    if mode is not permissions.Mode.BLOCK:
        _remember(pid)
        if permissions.ask(PERMISSION, agent, instance, folder, f"stop {_name(pid)} (process {pid})", pid, even_on_allow=unseen):
            return "asked"
    return "refused"


def act(request: permissions.PermissionRequest) -> None:
    """The person allowed stopping the process *request* names: stop it — checked again first, and
    only while it is the process they were asked about (see the module doc)."""
    with _asked_lock:
        expected = _asked.pop(request.pid, None)
    if expected is None:
        logger.info("blackbox: process %s is not one the person was asked about; not stopped", request.pid)
        return
    _stop(request.pid, request.agent, request.project, expected)


__all__ = ["PERMISSION", "UNSEEN_KIND", "act", "never", "on_refused"]
