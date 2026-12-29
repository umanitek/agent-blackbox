"""The working folder and the agent of the action being judged: ambient, scoped values (Context Object).

WHY: a command names a script by a relative path (``python3 r.py``), and which file that is
depends on the folder the agent runs it in. The agent's hook names that folder (``cwd``); the tool
call itself does not, and the checks only see the tool call. The one caller that knows it — the
guard's verdict for a coding agent's hook, the Hermes hook from inside its own process — sets it
around the verdict; File Shield's script reader asks for it. A ``ContextVar``: per thread and per
task, so two agents judged at the same time never see each other's folder.

The agent is set the same way: a folder rule the person scoped to one agent (File Shield's
sandbox permissions) is judged by the hook layer for that agent only (F9).

Usage::

    with working_in("/Users/me/app", agent="claude-code"):
        ...                       # the checks run here
    working_folder()              # "/Users/me/app" inside, "" when nobody said
    acting_agent()                # "claude-code" inside, "" when nobody said
"""

from __future__ import annotations

import contextlib
import contextvars
import os
from typing import Any, Iterator

from .. import path_spelling

#: The longest folder kept (the hooks bound theirs the same).
MAX_FOLDER_CHARS = 500

#: Tool-call arguments that name the folder a command runs in.
FOLDER_KEYS = ("workdir", "cwd", "working_directory", "dir")

#: The longest agent id kept (catalogue ids are short words).
MAX_AGENT_CHARS = 80

_FOLDER: contextvars.ContextVar[str] = contextvars.ContextVar("blackbox_working_folder", default="")
_AGENT: contextvars.ContextVar[str] = contextvars.ContextVar("blackbox_acting_agent", default="")
#: The sandbox profile (``<file>#<digest>``) the action's process runs in, when its hook PROVED it
#: runs inside Blackbox's sandbox (the canary test); "" otherwise (FIX-0626).
_SANDBOX: contextvars.ContextVar[str] = contextvars.ContextVar("blackbox_sandbox_profile", default="")
MAX_PROFILE_CHARS = 600
#: Whether the action is judged in the agent's hook runner itself (the engine's verdict could not be had), where no
#: question reaches the person: a refusal there never says the person was asked.
_HERE: contextvars.ContextVar[bool] = contextvars.ContextVar("blackbox_judged_here", default=False)

#: The mode an action was DECIDED in, while it is judged again later (the hook spool's replay); "" otherwise.
_DECIDED_MODE: contextvars.ContextVar[str] = contextvars.ContextVar("blackbox_decided_mode", default="")


@contextlib.contextmanager
def working_in(folder: str, agent: str = "") -> Iterator[None]:
    """The checks inside this block judge an action run in *folder* (absolute; "" = unknown) by
    *agent* (a catalogue id such as ``claude-code``; "" = unknown)."""
    token = _FOLDER.set(folder[:MAX_FOLDER_CHARS] if isinstance(folder, str) and folder.startswith("/") else "")
    agent_token = _AGENT.set(agent[:MAX_AGENT_CHARS] if isinstance(agent, str) else "")
    try:
        yield
    finally:
        _AGENT.reset(agent_token)
        _FOLDER.reset(token)


@contextlib.contextmanager
def sandboxed_in(profile_ref: str) -> Iterator[None]:
    """The checks inside this block judge an action whose hook proved it runs inside Blackbox's
    sandbox, in the profile *profile_ref* (``<file>#<digest>``; "" = not proven). Whether that
    profile is current and closes an item is checked per use (``shields.files.sandbox.run_closes``)."""
    token = _SANDBOX.set(profile_ref[:MAX_PROFILE_CHARS] if isinstance(profile_ref, str) else "")
    try:
        yield
    finally:
        _SANDBOX.reset(token)


@contextlib.contextmanager
def judging_here() -> Iterator[None]:
    """The checks inside this block run in the agent's hook runner, not in the engine (``agent_hooks.protect``'s
    ``judge_here``): nobody can be asked from here."""
    token = _HERE.set(True)
    try:
        yield
    finally:
        _HERE.reset(token)


def judged_here() -> bool:
    """Whether the action is judged in the agent's hook runner (:func:`judging_here`)."""
    return _HERE.get()


@contextlib.contextmanager
def decided_in(mode: str) -> Iterator[None]:
    """The checks inside this block judge an action decided earlier, in *mode* (``audit`` or ``block``; "" = not known):
    the settings read there say that mode, not the one saved now (``kernel.config.load_blackbox_config``; BB-289, BB-356)."""
    token = _DECIDED_MODE.set(mode)
    try:
        yield
    finally:
        _DECIDED_MODE.reset(token)


def decided_mode() -> str:
    """The mode the action being judged was decided in (:func:`decided_in`); "" when the saved one counts."""
    return _DECIDED_MODE.get()


def sandbox_profile() -> str:
    """The proven sandbox profile of the action being judged; "" when not proven."""
    return _SANDBOX.get()


def working_folder() -> str:
    """The folder the action being judged runs in; "" when its caller did not say."""
    return _FOLDER.get()


def acting_agent() -> str:
    """The agent whose action is being judged; "" when its caller did not say."""
    return _AGENT.get()


def call_folder(args: Any) -> str:
    """The folder a call runs in: its own working-folder argument (absolute, or relative to the
    caller's folder), else the caller's (:func:`working_folder`); "" when nobody says."""
    ambient = working_folder()
    for key in FOLDER_KEYS:
        value = args.get(key) if isinstance(args, dict) else None
        if isinstance(value, str) and value.strip():
            given = path_spelling.home_expanded(value.strip())
            if os.path.isabs(given):
                return os.path.normpath(given)
            return os.path.normpath(os.path.join(ambient, given)) if ambient else ""
    return ambient


__all__ = ["acting_agent", "call_folder", "decided_in", "decided_mode", "judged_here", "judging_here", "sandbox_profile", "sandboxed_in", "working_folder", "working_in"]
