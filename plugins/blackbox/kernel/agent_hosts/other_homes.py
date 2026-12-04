"""The config homes of a coding agent OTHER than its default one — the one list both the hook
installer and the self-protection guard read (LES-137: one definition, every layer).

An agent can be pointed at another config home (``CLAUDE_CONFIG_DIR``, ``CODEX_HOME`` …: a work
profile, a second account). Blackbox learns of one from the environment or from a hook event and
remembers it in ``$BLACKBOX_HOME/agent-hooks/profiles.json`` (written by ``agent_hooks.profiles``).
WHY here (security review 2026-12-03): the guard knew the default home's hook config only, so an
agent could strip Blackbox's hook out of ``~/.claude-work/settings.json`` unseen — the installer
put it back on its next cycle, but the window was open.

Usage::

    other_homes.named(host)           # ["/Users/me/.claude-work", …]: the variable's, then each remembered
    other_homes.config_files(host)    # [".../.claude-work/settings.json", …]: where Blackbox's hook is there
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Protocol

from .. import constants
from ..bounded_files import read_json_object


class HomedAgent(Protocol):
    """What this module reads of an agent (``agent_hosts.Host`` has it): its id, the variable that
    names another config home ("" when it has none) and its hook config's name inside a home."""

    id: str
    home_env: str
    home_config: str


def remembered_path() -> Path:
    """The file the remembered homes are kept in."""
    return constants.blackbox_home() / "agent-hooks" / "profiles.json"


def named(host: HomedAgent) -> list[str]:
    """Every other config home *host* was pointed at, as absolute folders: the one its variable
    names now, then each remembered one. Empty for an agent with no such variable. A folder is
    not checked for existing here (the installer does; the guard protects one about to be made)."""
    if not host.home_env:
        return []
    remembered = (read_json_object(remembered_path()) or {}).get(host.id, [])
    folders = [os.environ.get(host.home_env, ""), *(item for item in remembered if isinstance(item, str))]
    return list(dict.fromkeys(folder for folder in folders if folder and os.path.isabs(folder)))


def config_files(host: HomedAgent) -> list[str]:
    """The hook config file in each of :func:`named`'s homes."""
    return [os.path.join(folder, host.home_config) for folder in named(host)] if host.home_config else []
