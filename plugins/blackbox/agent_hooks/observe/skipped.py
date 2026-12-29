"""Why an agent runs none of its hooks: an option it was started with, its settings, or a trust the person has not given.

Usage::

    run_reason(host, pid, command, words, args)   # "started with --bare, which skips every hook" / ""
    config_home(host, pid)                        # the config home the process was given, "" for the usual one
"""

from __future__ import annotations

import re
from pathlib import Path

from ...kernel.agent_hosts import Host
from .. import profiles
from . import hook_trust, platform
from .hooks_off import hooks_switched_off

#: Runs whose hooks the agent itself skips (documented): the reason shown to the person.
_SKIPS = {("claude-code", "--bare"): "started with --bare, which skips every hook",
          ("opencode", "--pure"): "started with --pure, which loads no plugin, Blackbox's included"}


def config_home(host: Host, pid: int) -> str:
    """The config home *pid* was started with (``Host.home_env``), "" for the default one. The
    kernel's own record is asked first (a path with a space stays whole); ``ps``'s words are the
    fallback."""
    if not host.home_env:
        return ""
    exact = platform.process_variable(pid, host.home_env)
    if exact:
        return exact[:500]
    match = re.search(rf"(?:^|\s){re.escape(host.home_env)}=(\S+)", platform.process_environment(pid))
    return match.group(1)[:500] if match else ""


def run_reason(host: Host, pid: int, command: str, words: list[str], args: list[str]) -> str:
    """Why process *pid* (its line *command*, split as *words*; its program's *args*) runs no hook; "" when
    nothing this can read keeps them from running."""
    profile = config_home(host, pid)
    skipped = next((reason for (agent, flag), reason in _SKIPS.items() if agent == host.id and flag in words), "")
    skipped = skipped or hooks_switched_off(host, args, pid, command)
    # Hooks the agent itself will not run until the person trusts them (Codex, L7): this run is unseen.
    return skipped or hook_trust.run_reason(profiles.variant(host, Path(profile), default=not profile), words, Path.home())


__all__ = ["config_home", "run_reason"]
