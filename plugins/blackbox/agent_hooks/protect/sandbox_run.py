"""What is known of the sandboxed run a tool's output came from, for judging its refusals OUTSIDE
the sandbox (the dashboard's process): the profile its launcher applied and whether it has its own
PID namespace. LES-157: a check that reads the disk from here sees the outside view (KI-685: the
Docker socket is the sandbox's mask only inside), so the run's own profile decides.

The profile is read by the agent sandbox (a shield), which this package never imports: the composer
registers its answer with :func:`answer_hidden_sockets_with` (Observer-style seam), and its listeners for
each refusal seen with :func:`on_sandbox_refusal` (Observer; ``sandbox_errors.emit`` tells them).

Usage::

    answer_hidden_sockets_with(shields.run_hides_socket)      # the dashboard, once
    hides(SandboxRun("/…/claude-code.policy#ab12"), "/var/run/docker.sock")   # True / False / None
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Callable, Optional

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class SandboxRun:
    """*profile*: the profile the run's launcher applied (``<file>#<digest>``, from the run's own
    hook); *pid_namespace*: True when it runs in its own PID namespace (Linux below 6.12)."""

    profile: str = ""
    pid_namespace: bool = False


#: ``judge(profile, socket) -> bool``: does the profile a run started with hide *socket*?
_judge: list[Callable[[str, str], bool]] = []


def answer_hidden_sockets_with(judge: Callable[[str, str], bool]) -> None:
    """Registers how a run's profile is asked whether it hides a socket (one judge; the last wins)."""
    _judge[:] = [judge]


def hides(run: SandboxRun, socket: str) -> Optional[bool]:
    """Whether *run*'s profile hides *socket*; None when that can not be asked (no profile known, no
    judge registered, or the judge failed) — the caller then reads what it can see itself."""
    if not run.profile or not _judge:
        return None
    try:
        return bool(_judge[0](run.profile, socket))
    except Exception:   # health: allow BLE001 -- a judge's fault leaves the caller's own reading
        logger.warning("blackbox: the hidden-socket judge failed", exc_info=True)
        return None


@dataclass(frozen=True)
class RefusalSeen:
    """One sandbox refusal on a sandboxed call, and who it was: the *agent*, its *instance* (the
    session key Blackbox attributed the call to), its working *folder* and the hook's *pid* (0
    when not known)."""

    kind: str
    name: str
    agent: str
    instance: str
    folder: str
    pid: int = 0


_listeners: list[Callable[[RefusalSeen], None]] = []
#: How a refusal of a kind goes on for an agent in a folder (``answer_retry_with``): "now" (the person is asked and an
#: allow applies at once), "restart" (asked; applies at the agent's next start) or "" (nobody is asked).
RETRY_NOW, RETRY_RESTART = "now", "restart"
_retry_route: Optional[Callable[[str, str, str], str]] = None


def on_sandbox_refusal(listener: Callable[[RefusalSeen], None]) -> None:
    """Registers *listener* for every refusal seen (once per listener)."""
    if listener not in _listeners:
        _listeners.append(listener)


def answer_retry_with(route: Callable[[str, str, str], str]) -> None:
    """Sets the question a refusal's note asks: ``route(kind, agent, folder)`` -> :data:`RETRY_NOW`,
    :data:`RETRY_RESTART` or "" (the composer wires the sandbox permissions; this package never imports them)."""
    global _retry_route
    _retry_route = route


def retry_route(kind: str, agent: str, folder: str) -> str:
    """How a refusal of *kind* goes on for *agent* in *folder*; "" when nothing is wired or the question fails: a note
    promises the agent nothing it can not be sure of."""
    if _retry_route is None:
        return ""
    try:
        answer = _retry_route(kind, agent, folder)
    except Exception:   # health: allow BLE001 -- a failing question never reaches the agent's answer
        logger.warning("blackbox: the retry question for a sandbox refusal failed", exc_info=True)
        return ""
    return answer if answer in (RETRY_NOW, RETRY_RESTART) else ""


#: ``rule_on(path, agent, folder)`` -> the words of the person's folder rule on a path ("kept out", "read only") or "".
_folder_rule: Optional[Callable[[str, str, str], str]] = None


def name_folder_rules_with(rule_on: Callable[[str, str, str], str]) -> None:
    """Sets how a refused file's note learns that the person's folder rule closed it (wired as :func:`answer_retry_with`)."""
    global _folder_rule
    _folder_rule = rule_on


def folder_rule(path: str, agent: str, folder: str) -> str:
    """The words of the folder rule on absolute *path*; "" for none, when nothing is wired or when the question fails."""
    if _folder_rule is None or not path.startswith("/"):
        return ""
    try:
        return _folder_rule(path, agent, folder)
    except Exception:   # health: allow BLE001 -- a failing question leaves the note's general words
        logger.warning("blackbox: the folder-rule question for a sandbox refusal failed", exc_info=True)
        return ""


def tell_listeners(seen: RefusalSeen) -> None:
    """Hands *seen* to every listener; a failing listener is logged, never raised."""
    for listener in _listeners:
        try:
            listener(seen)
        except Exception:   # health: allow BLE001 -- a listener's fault never reaches the agent's answer
            logger.warning("blackbox: a sandbox refusal listener failed", exc_info=True)


__all__ = ["RETRY_NOW", "RETRY_RESTART", "RefusalSeen", "SandboxRun", "answer_hidden_sockets_with", "answer_retry_with", "folder_rule", "hides",
           "name_folder_rules_with", "on_sandbox_refusal", "retry_route", "tell_listeners"]
