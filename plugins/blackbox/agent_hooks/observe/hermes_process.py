"""Which running processes are sessions of the Hermes agent, and which of them wrote a line in Hermes's log.

WHY apart from ``observe.classify``: that one knows the coding agents, whose hooks prove a run is covered. Hermes has no
hook runner: an idle Hermes that loaded Blackbox says nothing, so listing every quiet one as unprotected would be a false
alarm. A Hermes process is looked for only when its log says a load failed (``agent_hooks.hermes_load``).

A Hermes started the normal way is ``python3 -I -c "<its launcher's script>" chat …`` (BB-LINUX-PENDING-01d019): what the
person typed stands after a script of about 6,800 characters with line breaks. The process list cuts that command (at its
first line break on Linux, at 4,000 characters everywhere), so the words are read from the kernel (``process_argv``). Where
the kernel does not give them, a command that looks like the launcher's is a Hermes that is not ``sure``.

Usage::

    found = sessions(observe.read_table())            # every Hermes process, Blackbox's own commands left out
    wrote(found, logged_at)                           # the one that started just before that line, or None
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import PurePath
from typing import Iterable, Mapping, Optional

from .. import observe   # the package's own process list and program reading (this module is loaded after it)
from . import platform

#: Hermes loads its plugins as it starts: a line belongs to a process that started at most this long before it. WHY
#: 20 s: Hermes gives one plugin 10 s (a real one failed 4 s after its start), and a longer reach would name a healthy one
#: opened before another that failed and ended.
LOAD_SECONDS = 20.0
#: Slack between the process list's start time and a log line's, both in whole seconds.
SLACK_SECONDS = 1.0
_MODULES = ("hermes_cli.main", "tui_gateway", "acp_adapter.entry")
_PROFILE_OPTIONS = ("-p", "--profile")
_INLINE = " -c "
#: What only Hermes's own start code does (``hermes_cli/_launchers.py``): it loads Hermes's bootstrap as a statement of its
#: own, then runs one of Hermes's entry modules.
_BOOTSTRAP = re.compile(r"(?:^|\n|; ) *import hermes_bootstrap\b")
_ENTRY = re.compile(r"(?:^|\n)from ([\w.]+) import main(?=\n)|run_module\('([\w.]+)', run_name='__main__'")
#: The launcher's option to run another module of Hermes in place of its main one.
_RUN_MODULE = "--run-module"
#: The launcher's script as the process list shows it, cut: its first line, or a name only that script uses.
_FIRST_LINE, _ITS_NAMES = "import os, re, sys", ("hermes_bootstrap", "_hermes_closure_repair")
#: How macOS's ``ps`` writes a line break. Linux's list ends the command there.
_PS_LINE_BREAK = "\\012"


@dataclass(frozen=True)
class Hermes:
    """A running Hermes. *sure*: its whole command was read; else it may be one of Blackbox's own commands."""

    pid: int
    started: float
    sure: bool = True


def _launched(proc: observe.Proc) -> Optional[tuple[str, list[str]]]:
    """``(Hermes's entry module, what the person typed)`` of a Hermes started through its launcher; ("", []) for any other
    program; None when it looks like the launcher and its words can not be read."""
    if _INLINE not in proc.command:
        return "", []
    argv = platform.process_argv(proc.pid)
    if not argv or _first_line(" ".join(argv)) != _first_line(proc.command):   # ended, or another process has its number now
        return None if _looks_like_it(proc.command) else ("", [])
    at = next((place for place, word in enumerate(argv[1:], start=1) if not word.startswith("-") or word == "-c"), len(argv))
    script, words = "".join(argv[at + 1:at + 2]) if argv[at:at + 1] == ["-c"] else "", argv[at + 2:]
    entry = _ENTRY.search(script)
    if entry is None or not _BOOTSTRAP.search(script):
        return "", []
    if words[:1] == [_RUN_MODULE]:
        return "".join(words[1:2]), words[2:]
    return entry[1] or entry[2], words


def _first_line(command: str) -> str:
    """*command* up to its first line break of any kind, as each system's list can show it."""
    return next(iter(command[:observe.MAX_COMMAND].replace(_PS_LINE_BREAK, "\n").splitlines()), "")


def _looks_like_it(command: str) -> bool:
    """Whether *command*, as the process list cut it, can be the launcher's."""
    _python, _options, script = command.partition(" -I" + _INLINE)
    return _first_line(script) == _FIRST_LINE or any(name in script for name in _ITS_NAMES)


def _hermes(proc: observe.Proc) -> Optional[Hermes]:
    """*proc* as a Hermes that may hold a session; None for any other program and for ``hermes blackbox …``."""
    program, words = observe.program_of(proc)
    if PurePath(program).name != "hermes" and not program.startswith(_MODULES):
        launched = _launched(proc)
        if launched is None:
            return Hermes(proc.pid, proc.started, sure=False)
        program, words = launched
        if not program.startswith(_MODULES):
            return None
    while words and words[0].startswith("-"):   # `hermes -p work blackbox sync`: the options before the command
        words = words[2:] if words[0] in _PROFILE_OPTIONS else words[1:]
    return None if words[:1] == ["blackbox"] else Hermes(proc.pid, proc.started)


def sessions(table: Mapping[int, observe.Proc]) -> list[Hermes]:
    """The Hermes processes in *table* that may hold a session; Blackbox's own ``hermes blackbox …`` are not."""
    return [found for found in map(_hermes, table.values()) if found is not None]


def wrote(found: Iterable[Hermes], logged_at: float, taken: Iterable[int] = ()) -> Optional[Hermes]:
    """The process of *found* that wrote a load line at *logged_at*: the last ``sure`` one started before it, within
    :data:`LOAD_SECONDS`. *taken*: pids another line was matched to, used again only when no other fits. None: it ended,
    or it can not be told."""
    near = [proc for proc in found if proc.sure and -SLACK_SECONDS <= logged_at - proc.started <= LOAD_SECONDS]
    used = set(taken)
    return max(near, key=lambda proc: (proc.pid not in used, proc.started), default=None)
