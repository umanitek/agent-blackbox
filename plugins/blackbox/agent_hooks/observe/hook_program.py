"""Whose a hook event is when several agents run ONE agent's hook file.

Devin CLI reads Claude Code's hook files by default, so a Devin session runs the hook Blackbox wrote
for Claude Code. Who ran it is read from the kernel: the program that started the hook, past the
shell an agent starts it through. Only a program that is Devin's OWN install (the same proof an
event's sender needs, ``kernel.agent_hosts.is_agents_program``) makes the event Devin's.

WHY never a variable or a command line: the environment and the arguments a hook sees are chosen by
whoever starts the agent, so neither may decide whose rules judge an event or whether it is recorded.
Anything that can not be told leaves the event with the agent whose hook it is.

Usage::

    event, reported = acting_event({"agent": "claude-code", "pid": hook_parent_pid, …})
    # event["agent"] is "claude-code" or "devin"; reported: Devin's own hook records this action too
"""

from __future__ import annotations

from pathlib import Path, PurePath
from typing import Any

from ...kernel.agent_hosts import BY_ID, is_agents_program
from ..protect import config_edit
from . import platform

#: Whose hook file -> the other agent that reads it too (docs.devin.ai: ``read_config_from.claude``).
SHARED_HOOK_FILES = {"claude-code": "devin"}
#: Devin Local, the desktop app: its processes are named "Devin" or "Devin Helper", never ``devin``.
APP_FOLDERS = {"devin": "/Applications/Devin.app/"}
#: The shells an agent starts a hook command through, and how many parents are looked at.
SHELLS = frozenset({"sh", "bash", "dash", "zsh"})
MAX_PARENTS = 4


def hook_program(pid: int) -> str:
    """The program (the kernel's path) that ran the hook whose parent is *pid*: the first of *pid*
    and its parents that is not a shell; "" when it can not be read."""
    for parent, *_rest in platform.process_ancestry(pid, MAX_PARENTS) or []:
        program = platform.process_path(parent)
        if PurePath(program).name not in SHELLS:
            return program   # "" too: an unreadable parent is never skipped
    return ""


def acting_event(event: dict[str, Any]) -> tuple[dict[str, Any], bool]:
    """A checked hook *event* (``protect.events.validate``) as the agent's that really ran the hook,
    and whether that agent's own Blackbox hook reports the same action (record it once, there)."""
    other, pid = SHARED_HOOK_FILES.get(event["agent"]), event["pid"]
    if other is None or pid <= 1:
        return event, False
    program = hook_program(pid)
    if not program or not (program.startswith(APP_FOLDERS[other]) or is_agents_program(program, Path.home(), other)):
        return event, False
    # The config home and entry point were read for the agent whose hook file it is: not this one's.
    return {**event, "agent": other, "profile": "", "entry": ""}, bool(config_edit.installed_commands(BY_ID[other], Path.home()))


__all__ = ["SHARED_HOOK_FILES", "acting_event", "hook_program"]
