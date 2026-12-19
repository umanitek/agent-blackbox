"""An agent started with its hooks off: by a run setting, or under a home that holds no Blackbox hook.

Pentest 2026-12-03 (E4): a hooked agent ran ``claude --settings '{"disableAllHooks": true}' -p …``
and ``CLAUDE_CONFIG_DIR=/tmp/empty claude -p …``. Writing the same switch into a settings FILE was
refused in every mode; given on the command line, or by pointing the agent at an empty home, it
passed — and the child ran with no hook, every one of its tool calls unjudged.

:func:`launch_without_hooks` reads a command line's words and answers for each simple command that
starts a coding agent (``kernel.agent_hosts``: its programs, or its package run through ``npx``):

* a run setting (:attr:`~.Host.run_settings` — ``--settings`` text or file, ``-c key=value``) that
  spells a hooks switch OFF;
* the agent's home moved (:attr:`~.Host.home_env`, or ``HOME`` itself) to a folder whose config
  holds no Blackbox hook, or to one worked out only when the command runs.

A person's own second profile keeps working: Blackbox hooks every profile it knows, so its config
names Blackbox's runner and the launch passes.

Usage::

    launch_without_hooks("CLAUDE_CONFIG_DIR=/tmp/e claude -p hi", spelling)   # "Claude Code started under a home …"
    launch_without_hooks("claude -p hi", spelling)                             # ""
"""

from __future__ import annotations

import os
import re
from typing import Optional

from ...kernel import action_context, path_spelling
from ...kernel.agent_hosts import HOSTS, Host
from ...kernel.bounded_files import read_small_text
from ..paths import config_sections
from ..paths.shell_words import segments, words

_MAX_FILE_BYTES = 256 * 1024
_ASSIGNMENT = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)=(.*)$", re.DOTALL)
#: Words that run the command after them (their own options skipped).
_WRAPPERS = frozenset({"env", "sudo", "doas", "nohup", "exec", "time", "command", "nice", "setsid", "stdbuf", "timeout", "caffeinate"})
#: Runners that fetch and run a package by name.
_PACKAGE_RUNNERS = frozenset({"npx", "bunx", "pnpx", "uvx", "pipx"})
_RUN_TIME = re.compile(r"\$|`")


def _started(segment: list[str]) -> tuple[Optional[Host], dict[str, str], list[str]]:
    """``(the agent this simple command starts, the variables it sets for it, its arguments)``."""
    variables: dict[str, str] = {}
    runner = False
    for index, word in enumerate(segment):
        assigned = _ASSIGNMENT.match(word)
        if assigned:
            variables[assigned.group(1)] = assigned.group(2)
            continue
        name = os.path.basename(word)
        if word.startswith("-") or name in _WRAPPERS or word in ("export", "dlx", "exec", "run", "x", "--"):
            continue
        if name in _PACKAGE_RUNNERS or name in ("pnpm", "yarn", "bun", "npm"):
            runner = True
            continue
        if word.isdigit():   # ``timeout 30 claude``
            continue
        for host in HOSTS:
            package = word[:1] + word[1:].split("@", 1)[0]   # ``@scope/name@1.2`` -> ``@scope/name``
            if name in host.programs or name in host.commands or (runner and package in host.packages):
                return host, variables, segment[index + 1:]
        return None, variables, []
    return None, variables, []


def _folder(value: str, home: str) -> Optional[str]:
    """The folder *value* names; None when only running the command would tell."""
    value = value.strip("'\"")
    for spelling in ("${HOME}", "$HOME"):
        if value.startswith(spelling):
            value = home + value[len(spelling):]
    if _RUN_TIME.search(value) or not value:
        return None
    value = path_spelling.home_expanded(value)
    return os.path.normpath(value if os.path.isabs(value) else os.path.join(action_context.working_folder() or home, value))


def _hooked(config: str) -> bool:
    """True when the hooks config at *config* names Blackbox's runner."""
    text = read_small_text(config, _MAX_FILE_BYTES) if os.path.isfile(config) else None
    return bool(text) and config_sections.HOOKS_FOLDER in text


def _moved_home(host: Host, variables: dict[str, str], home: str) -> str:
    for name, config in ((host.home_env, host.home_config), ("HOME", host.config)):
        if not name or name not in variables:
            continue
        folder = _folder(variables[name], home)
        if folder is None:
            return f"{host.name} started under a home worked out when the command runs ({name})"
        if not _hooked(os.path.join(folder, config)):
            return f"{host.name} started under a home with no Blackbox hook ({name}={folder})"
    return ""


def _setting_off(host: Host, arguments: list[str], spelling: re.Pattern[str], home: str) -> str:
    forms = dict(host.run_settings)
    for index, word in enumerate(arguments):
        option, glued, value = word.partition("=")
        if option not in forms:
            continue
        given = value if glued else (arguments[index + 1] if index + 1 < len(arguments) else "")
        text = given
        if forms[option] == "json" and not given.lstrip().startswith("{"):
            path = _folder(given, home)
            text = (read_small_text(path, _MAX_FILE_BYTES) or "") if path and os.path.isfile(path) else given
        if spelling.search(text):
            return f"{host.name} started with its hooks switched off ({option})"
    return ""


def launch_without_hooks(command: str, spelling: re.Pattern[str]) -> str:
    """Why a coding agent *command* starts would run without Blackbox's hooks ("" = it would not,
    or the command starts none). *spelling* finds a hooks switch set OFF in text."""
    home = os.path.expanduser("~")
    exported: dict[str, str] = {}
    for segment in segments(words(command)):
        host, variables, arguments = _started(segment)
        if host is None:
            if segment and segment[0] == "export":
                exported.update(variables)
            continue
        reason = _setting_off(host, arguments, spelling, home) or _moved_home(host, {**exported, **variables}, home)
        if reason:
            return reason
    return ""
