"""Who asked a broker, and the sandbox permission's answer for them — shared by every brokered
action (open a link, open an app, stop a process, run AppleScript).

The agent and instance come from Blackbox's own attribution (``ShieldContext.owner_of_pid``) of
the process holding the request's connection (``ShieldContext.peer`` → ``platform.connection_pid``),
never from the request: a ``pid`` in the body is the asking agent's to choose, and one agent named
another's process to get its "allow" (independent review 2026-11-26, finding 6). No peer, or no
process found: the asker is unknown (judged by the rules for every agent). The working folder is
the client's (an agent can ``cd`` anywhere, so naming it is no weaker than being there).

Each action's door (``open_link``, ``open_app``, ``applescript.run``) does only the cheap steps —
validate, find who asked, decide the permission — and answers a :class:`Planned` action; the
broker (``brokered.API_WRITES``) starts it as a job and answers at once. The slow part (the threat
check, opening, running the script) runs in the job (KI-632's pattern; LES-143).

Usage::

    asked = Asking.of(context, body)
    decide("open-links", asked, "open https://github.com/login/device")   # raises unless allowed
    return Planned("open-link", "open https://…", asked, work=lambda: (0, "Opened."), check=lambda: "")
"""

from __future__ import annotations

import logging
import os
from dataclasses import dataclass
from typing import Any, Callable, Mapping, Optional

from .....kernel import path_spelling
from ....shield_api import InstanceRef, ShieldApiError, ShieldContext
from .. import permissions, platform

#: The broker's answer while the person has not answered the request yet: the client asks again.
WAITING = 423
MAX_CWD_CHARS = 1024
logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class Asking:
    """The asker of one brokered request: *owner* (None when not known), the *folder* it is judged in (where its agent
    was started, narrowed only inside it; "" when that could not be told — security review B2), the *pid* holding the
    request's connection (0 when not known), and *cwd*, the folder the request names, canonical: used ONLY to find a
    file it names by a relative path (each broker still checks that file itself), never to choose a rule."""

    owner: Optional[InstanceRef]
    folder: str
    pid: int
    cwd: str = ""

    @property
    def agent(self) -> str:
        return self.owner.agent if self.owner is not None else ""

    @property
    def instance(self) -> str:
        return self.owner.instance if self.owner is not None else ""

    @staticmethod
    def of(context: ShieldContext, body: Mapping[str, Any]) -> Asking:
        cwd = body.get("cwd")   # the body's "pid" is accepted from older clients and never believed
        pid = platform.connection_pid(context.peer)
        asked = cwd if isinstance(cwd, str) and len(cwd) <= MAX_CWD_CHARS and "\x00" not in cwd else ""
        owner, launched = None, ""
        if pid and context.owner_of_pid is not None:
            try:
                owner = context.owner_of_pid(pid)
                if owner is not None and context.launch_folder_of_pid is not None:
                    launched = context.launch_folder_of_pid(pid, owner.agent)
            except Exception:   # health: allow BLE001 -- the request is judged as an unknown agent's, in no folder
                logger.debug("blackbox: the asking agent of a brokered request could not be found", exc_info=True)
        # Where the agent was started; the body's folder only narrows it (security review B2: never another project's)
        return Asking(owner, path_spelling.narrowed_folder(launched, asked), pid,
                      os.path.realpath(asked) if asked.startswith("/") else "")


@dataclass(frozen=True)
class Planned:
    """An action its door allowed, to be done in a job: its *tool* (``open-link`` …), the *command*
    as the person reads it, who *asked*, the *work* (``() -> (exit code, message)``) and the
    *check* that runs first in the job (``() -> refusal``, "" = go on; a failing check refuses)."""

    tool: str
    command: str
    asked: Asking
    work: Callable[[], tuple[int, str]]
    check: Optional[Callable[[], str]] = None


def decide(permission: str, asked: Asking, what: str, show_whole: bool = False, target: str = "") -> None:
    """Raises :class:`ShieldApiError` (423 while the person is asked, 403 when refused) unless
    *permission* lets *asked* do *what* now (a once grant is spent here). *target*: the one host or
    item it is for, when the permission takes targets (its own rule, request and cool-down)."""
    decision = permissions.broker_decision(permission, asked.agent, asked.instance, asked.folder, what, asked.pid, show_whole,
                                           target)
    if decision == permissions.WAITING:
        raise ShieldApiError(WAITING, "Blackbox asked you whether this agent may do this; it happens once you allow it.")
    if decision == permissions.REFUSED:
        name = permissions.BY_ID[permission].name + (f" ({target})" if target else "")
        raise ShieldApiError(403, f"{name} is blocked for this AI agent in Blackbox's sandbox permissions; do it yourself.")


__all__ = ["WAITING", "Asking", "Planned", "decide"]
