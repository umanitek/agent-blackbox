"""The part of another program's config file that is Blackbox's: the ``blackbox:`` entry of a
Hermes ``config.yaml``, the ``"blackbox": {…}`` entry of a JSON config (OpenClaw's), and the hook
commands Blackbox wrote into a coding agent's hooks file (``~/.claude/settings.json`` and the like).
The self-protection guard (:mod:`.guard_settings`) refuses an edit that reaches this part and leaves
the rest of the file to the person and their agent.

A hooks file has no ``blackbox`` key: Blackbox's part is each line that runs its hook launcher from
its ``agent-hooks`` folder. An edit is judged on the file it LEAVES (as a startup file's PATH block
is): every such line must still be there, as often as now, byte for byte (FIX-0558: a multi-edit turning
``runner`` into ``x`` inside the command named no ``blackbox`` and was let through).

Usage::

    blackbox_section("model: x\nblackbox:\n  mode: block\n")   # "blackbox:\n  mode: block"
    json_entry('{"blackbox": {"mode": "block"}, "x": 1}')        # '"blackbox": {"mode": "block"}'
    edit_keeps_hook_commands("~/.claude/settings.json", {"edits": [...]})   # True / False / None
"""

from __future__ import annotations

import os
import re
from typing import Any, Optional

from ...kernel import constants
from ...kernel.bounded_files import read_small_text
from . import guard_startup

#: The folder Blackbox's hook launcher and runner live in (``agent_hooks`` writes them there).
HOOKS_FOLDER = "agent-hooks"


def hook_commands(config_text: str) -> list[str]:
    """The lines of an agent's hooks file that run Blackbox's hooks, stripped (one per hook entry)."""
    folder = str(constants.blackbox_home() / HOOKS_FOLDER) + os.sep
    return [line.strip() for line in config_text.splitlines() if folder in line]


def edit_keeps_hook_commands(config_path: str, args: Any) -> Optional[bool]:
    """Whether an edit of an agent's hooks file leaves every Blackbox hook command in it untouched,
    judged on the result. None when there is nothing to judge here: no such command in the file,
    or an edit that can not be applied (a patch, an old text not in the file)."""
    current = read_small_text(os.path.expanduser(str(config_path)), guard_startup.MAX_CONFIG_BYTES)
    commands = hook_commands(current or "")
    result = guard_startup.edited_text(current, args) if commands and isinstance(args, dict) else None
    if result is None:
        return None
    after = [line.strip() for line in result.splitlines()]
    return all(after.count(command) >= commands.count(command) for command in set(commands))


def blackbox_section(config_text: str) -> str:
    """The lines of the ``blackbox:`` entry in a Hermes config (the key and everything indented under it)."""
    lines, section, indent = config_text.splitlines(), [], None
    for line in lines:
        stripped = line.lstrip()
        if indent is None:
            if re.match(r"blackbox\s*:", stripped):
                indent = len(line) - len(stripped)
                section.append(line)
            continue
        if stripped and len(line) - len(stripped) <= indent:
            break
        section.append(line)
    return "\n".join(section)


def json_entry(config_text: str) -> str:
    """The text of the ``"blackbox": {…}`` entry in a JSON config (OpenClaw's), braces matched."""
    start = re.search(r'"blackbox"\s*:\s*\{', config_text)
    if not start:
        return ""
    depth = 0
    for position in range(start.end() - 1, len(config_text)):
        depth += {"{": 1, "}": -1}.get(config_text[position], 0)
        if depth == 0:
            return config_text[start.start():position + 1]
    return config_text[start.start():]


__all__ = ["blackbox_section", "edit_keeps_hook_commands", "hook_commands", "json_entry"]
