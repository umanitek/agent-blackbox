"""Each agent's install as Blackbox RECORDED it: what "the agent's own program" means for a hook event (BB-074).

WHY: DEC-144's last condition believes a hook event only when one of the runner's parents is the agent's OWN
program. Judged by a list of known places alone (``installs.is_agents_program``: the native installers, npm
under nvm, fnm, asdf, mise, Volta…), a Claude Code installed with npm under Node's official tarball
(``~/m5/node``) or any other prefix was "not its own install", and every real event was refused — Blackbox was
blind to a real agent (live round M4, 2026-12-14). So the install is also decided from what was recorded:
the person's command (``~/.local/bin/claude`` first — a guarded place — then the PATH) followed to its real
file, and the npm package folder above it whose ``package.json`` names the agent's package
(``@anthropic-ai/claude-code``); a real file itself when it came from a guarded command folder and belongs to
no package.

When (trust on first use, ONE person-run moment — review of 66eee235f7): only ``blackbox attach`` (which the
installer runs) records, :func:`record`, and only for an agent not yet recorded — ONE install each, the first the
person's command reaches, or nothing found, recorded as an empty list so the window closes; the person's own
Protect re-records ONLY the agent protected, from the command its attach recorded (:func:`protect`); the
periodic hook-watch rewrite only keeps the record (:func:`kept`), so a program planted at any time is never recorded. The record lives in ``judge-here.json`` in Blackbox's home
(a self-protection place), and every recorded install joins the hook-caller places every layer guards
(``agent_hosts.hook_callers``): an agent may not rewrite the code that runs the hooks.

Usage::

    record(HOSTS)                               # {"claude-code": ["/Users/a/m5/node/lib/node_modules/@anthropic-ai/claude-code"], "codex": []}
    protect(BY_ID["claude-code"])               # the person's Protect: that agent only, from its recorded command
    kept()                                      # the record as it stands, for the periodic rewrite
    believes(program, "claude-code")            # inside a recorded install
    places()                                    # every recorded install, for the guard
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Iterable, Protocol

from .. import constants
from ..bounded_files import atomic_write, read_small_text
from . import runner_record
from .installs import COMMAND_FOLDERS, SYSTEM_PROGRAM_ROOTS

#: The record's key in ``judge-here.json``.
INSTALLS_KEY = "agent_installs"
#: The command each recording resolved from, so a later Protect re-resolves THAT command, not a PATH.
COMMANDS_KEY = "agent_commands"
#: How far above a program its package's ``package.json`` is looked for, and the most of one read.
MAX_PARENTS = 8
MAX_PACKAGE_JSON = 64 * 1024


class _Agent(Protocol):
    id: str
    programs: tuple[str, ...]
    packages: tuple[str, ...]


def recorded() -> dict[str, tuple[str, ...]]:
    """Every agent's recorded installs (absolute real paths)."""
    listed = runner_record._record().get(INSTALLS_KEY)
    if not isinstance(listed, dict):
        return {}
    return {str(agent): tuple(str(path) for path in paths if isinstance(path, str) and os.path.isabs(path))
            for agent, paths in listed.items() if isinstance(paths, list)}


def recorded_commands() -> dict[str, str]:
    """The command each agent's recording resolved from (the person's, at attach; "" when none was found)."""
    listed = runner_record._record().get(COMMANDS_KEY)
    return {str(agent): str(command) for agent, command in listed.items() if isinstance(command, str)} if isinstance(listed, dict) else {}


def kept() -> dict[str, dict]:
    """The record as it stands, both keys, for the periodic rewrite of ``judge-here.json`` (it never records)."""
    return {INSTALLS_KEY: {agent: list(paths) for agent, paths in recorded().items()}, COMMANDS_KEY: recorded_commands()}


def record(agents: Iterable[_Agent], retrust: bool = False) -> dict[str, list[str]]:
    """The person-run recording (``blackbox attach``, run in the person's shell or by the installer): every agent
    not yet recorded gets its ONE install and the command that reached it — from the guarded command folders,
    then THIS process's PATH, which is the person's here — or nothing found, recorded as an empty list so the
    window closes; *retrust* records the listed agents afresh. Other agents' records are kept."""
    known = {} if retrust else recorded()
    found = {agent.id: discover(agent) for agent in agents if agent.id not in known}
    _write(found)
    return {agent: [install] if install else [] for agent, (install, _command) in found.items()}


def protect(agent: _Agent) -> list[str]:
    """The person's Protect of ONE agent re-records only that agent (review of 3e8c41de49), from the guarded
    command folders and the command its attach recorded — never the PATH of the process running it (the
    dashboard's may differ from the person's shell)."""
    command = recorded_commands().get(agent.id, "")
    install, used = discover(agent, path_folders=(), also=(command,) if command else ())
    _write({agent.id: (install, used)})
    return [install] if install else []


def _write(found: dict[str, tuple[str, str]]) -> None:
    """*found* (agent -> (install, command)) merged into the record in ``judge-here.json``; others kept."""
    target = constants.blackbox_home().joinpath(*runner_record.FILE)
    data = runner_record._record()
    record_now = kept()
    data[INSTALLS_KEY] = {**record_now[INSTALLS_KEY], **{agent: [install] if install else [] for agent, (install, _c) in found.items()}}
    data[COMMANDS_KEY] = {**record_now[COMMANDS_KEY], **{agent: command for agent, (_i, command) in found.items()}}
    target.parent.mkdir(parents=True, exist_ok=True)
    atomic_write(target, json.dumps(data, indent=1) + "\n")


def discover(agent: _Agent, home: Path | None = None, path_folders: tuple[str, ...] | None = None,
             also: tuple[str, ...] = ()) -> tuple[str, str]:
    """*agent*'s ONE install and the command that reached it: the first the person's command reaches — the
    guarded command folders first (``~/.local/bin/claude``…), then *also* (a command recorded before), then
    *path_folders* in order (None: this process's PATH) — as its npm package folder, or the real file a
    guarded command folder points at (("", "") when none). A system program (``/usr``, Homebrew…) is judged by
    ``installs``."""
    home = home or Path.home()
    guarded = [str(home / folder / program) for program in agent.programs for folder in COMMAND_FOLDERS]
    folders = os.environ.get("PATH", "").split(os.pathsep) if path_folders is None else list(path_folders)
    on_path = [os.path.join(folder, program) for program in agent.programs for folder in folders if os.path.isabs(folder)]
    for candidate in dict.fromkeys([*guarded, *also, *on_path]):
        if not os.path.exists(candidate):
            continue
        real = os.path.realpath(candidate)
        if any(real == root or real.startswith(root + "/") for root in SYSTEM_PROGRAM_ROOTS):
            return "", candidate   # the person's command is a system program: ``installs`` judges it
        package = _package_folder(real, agent.packages)
        if package:
            return package, candidate
        if candidate in guarded and os.path.isfile(real):
            return real, candidate
    return "", ""


def _package_folder(real: str, packages: tuple[str, ...]) -> str:
    """The folder above *real* whose ``package.json`` names one of *packages* ("" when none within reach)."""
    folder = os.path.dirname(real)
    for _ in range(MAX_PARENTS):
        text = read_small_text(os.path.join(folder, "package.json"), MAX_PACKAGE_JSON)
        if text is not None:
            try:
                name = json.loads(text).get("name")
            except (ValueError, AttributeError):
                name = None
            if name in packages:
                return folder
        parent = os.path.dirname(folder)
        if parent == folder:
            break
        folder = parent
    return ""


def believes(path: str, agent: str) -> bool:
    """*path* (resolved) is, or lies inside, one of *agent*'s recorded installs."""
    real = os.path.realpath(path) if path else ""
    return bool(real) and any(real == place or real.startswith(place.rstrip("/") + "/") for place in recorded().get(agent, ()))


def places() -> tuple[str, ...]:
    """Every recorded install of every agent (for the guarded hook-caller places)."""
    return tuple(dict.fromkeys(path for paths in recorded().values() for path in paths))


__all__ = ["COMMANDS_KEY", "INSTALLS_KEY", "believes", "discover", "kept", "places", "protect", "record", "recorded", "recorded_commands"]
