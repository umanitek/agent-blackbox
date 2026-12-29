"""The installed code that CALLS Blackbox's hooks — THE one list every layer guards (LES-137).

WHY (scorecard row M-A9, LOOP-002 cycle 5): self-protection kept Blackbox's folders, every agent's
hook config and the shell startup files, but not the program that reads that config and runs the
hooks. An agent that rewrote it (the installed Hermes's ``model_tools.py``, a ``.pth`` in its venv,
the ``hermes`` launcher, Claude Code's own ``cli.js``) started the next session with the hooks
skipped or answered "allow" while the hook config still read intact — so "an agent's hooks are on"
stayed green while no hook ran. ATT&CK T1574 (Hijack Execution Flow) and CWE-427 name the class.

What is listed, per person (``home``):

* the installed Hermes — the whole ``$HERMES_HOME/hermes-agent`` copy, venv included (a module or
  ``.pth`` made beside the existing ones runs too, as BB-045 found for Blackbox's own venv);
* the Hermes launchers in ``~/.local/bin`` — ONLY ``hermes``, ``hermes-agent`` and ``hermes-acp``:
  the rest of that folder is the person's own programs and stays theirs (``kernel.persistence_places
  .user_path_folders`` judges it apart);
* each agent's own install that its vendor's installer puts in the home (:data:`NATIVE_INSTALLS`);
* each catalogued agent's npm package (``Host.packages``) and the command the person types
  (``Host.programs``: ``claude``, ``codex``, ``cursor-agent``…) under every per-user Node prefix
  (:data:`NODE_PREFIXES`: ``lib/node_modules/<package>`` and ``bin/<command>`` — npm's own, nvm, fnm,
  asdf, mise, Volta) and in every shim folder (:data:`COMMAND_FOLDERS`: ``~/.local/bin``, Volta's,
  asdf's and mise's shims, bun's, pnpm's), plus pnpm's and bun's global package folders. WHY the
  commands too (review of 2f84bcae4c): the person RUNS ``~/.local/bin/claude``; an agent that
  rewrote it, or pointed the link at its own file, owned the next session. A system prefix
  (Homebrew's ``lib``, ``bin``) is judged with the other program places (``persistence_places.HOMEBREW_OWNED``).

A source checkout of Hermes a developer works in is NOT listed: only the copy the person runs.

Usage::

    from plugins.blackbox.kernel import agent_hosts
    agent_hosts.hook_callers(Path.home(), constants.hermes_root())   # absolute patterns, fnmatch-style
"""

from __future__ import annotations

import fnmatch
import os
from pathlib import Path

#: The Hermes launchers its installer links into ``~/.local/bin`` (``hermes_cli._launchers``).
HERMES_LAUNCHERS = ("hermes", "hermes-agent", "hermes-acp")
#: The installed Hermes copy under ``$HERMES_HOME`` (its installer's ``repo`` folder).
HERMES_INSTALL = "hermes-agent"
#: Agent installs a vendor's own installer puts in the home, by agent id (relative to the home).
NATIVE_INSTALLS = {
    "claude-code": (".local/share/claude",),           # Claude Code's native installer: versions/<v>/…
    "cursor": (".local/share/cursor-agent",),           # the Cursor CLI's installer: versions/<v>/…
    # opencode's install script puts its program in .opencode/bin. WHY the bin folder and not .opencode:
    # a place one level under the home is overlapped by any "*/<x>" word (a cron schedule) read as a path.
    "opencode": (".opencode/bin",),
}
#: Per-user Node prefixes (relative to the home), each with ``lib/node_modules`` and ``bin``: a custom
#: ``npm prefix`` the npm docs suggest, ``~/.local``, and the version managers' per-version installs
#: (nvm, fnm on Linux and macOS, asdf, mise, Volta's node images).
NODE_PREFIXES = (
    ".npm-global", ".npm-packages", ".local", ".nvm/versions/node/*",
    ".local/share/fnm/node-versions/*/installation", "Library/Application Support/fnm/node-versions/*/installation",
    ".asdf/installs/nodejs/*", ".local/share/mise/installs/node/*", ".volta/tools/image/node/*",
)
#: Package folders that are not under a prefix's ``lib/node_modules``: Volta's package images,
#: pnpm's and bun's globals.
PACKAGE_FOLDERS = (".volta/tools/image/packages/*/lib/node_modules", ".local/share/pnpm/global/*/node_modules",
                   "Library/pnpm/global/*/node_modules", ".bun/install/global/node_modules")
#: Folders that hold the command the person types (a link or a shim to the install).
COMMAND_FOLDERS = (".local/bin", ".volta/bin", ".asdf/shims", ".local/share/mise/shims", ".bun/bin",
                   ".local/share/pnpm", "Library/pnpm")


#: Folders a program is installed in that an agent can not write: the system's own, Homebrew's (its
#: program places are refused, ``persistence_places.HOMEBREW_OWNED``), Nix's and snap's stores, and
#: the apps folder IDE agents (Cursor, Windsurf) are installed in.
SYSTEM_PROGRAM_ROOTS = ("/usr", "/bin", "/sbin", "/opt/homebrew", "/home/linuxbrew/.linuxbrew", "/nix/store", "/snap",
                        "/Applications")


def version_file_agent(real: str) -> str:
    """The agent whose native install keeps the file *real* as one of its versions (``…/.local/share/claude/versions/2.1.358``),
    "" for any other path. WHY (BB-368): such a file is named by its number, so its name says nothing."""
    folder = os.path.dirname(real)
    return next((agent for agent, places in NATIVE_INSTALLS.items() if any(folder.endswith(f"/{place}/versions") for place in places)), "")


def is_agents_program(path: str, home: Path, agent: str, programs: tuple[str, ...], packages: tuple[str, ...]) -> bool:
    """True when the real file *path* is *agent*'s OWN installed program: inside its native install
    (:data:`NATIVE_INSTALLS`) or its npm package under a per-user prefix, or — in
    :data:`SYSTEM_PROGRAM_ROOTS` — a file named as the agent's program (*programs*) or inside its
    package's ``node_modules`` folder. WHY (review of DEC-144's build, twice): recognised by its command
    line, ``python3 /tmp/x/claude`` passed; recognised by any system path, ``exec -a claude /bin/bash``
    passed (the kernel shows /bin/bash). A program file an agent can write, or another program, is not
    that agent."""
    real = os.path.realpath(path) if path else ""
    if not real or not os.path.isabs(real):
        return False
    folders = [f"{prefix}/lib/node_modules" for prefix in NODE_PREFIXES] + list(PACKAGE_FOLDERS)
    own = [str(home / folder) for folder in NATIVE_INSTALLS.get(agent, ())]
    own += [str(home / folder / package) for folder in folders for package in packages]
    if any(fnmatch.fnmatch(real, place) or fnmatch.fnmatch(real, place + "/*") for place in own):
        return True
    in_system = any(real == root or real.startswith(root + "/") for root in SYSTEM_PROGRAM_ROOTS)
    return in_system and (os.path.basename(real) in programs or any(f"/node_modules/{package}/" in real for package in packages))


def hook_callers(home: Path, hermes_root: Path, packages: tuple[str, ...], commands: tuple[str, ...] = ()) -> tuple[str, ...]:
    """Every place of installed code that calls the hooks, as absolute patterns. *packages* and
    *commands*: the npm package names and the commands to list (``agent_hosts.hook_callers`` passes
    every catalogued agent's)."""
    places = [str(hermes_root / HERMES_INSTALL)]
    places += [str(home / ".local" / "bin" / name) for name in HERMES_LAUNCHERS]
    places += [str(home / folder) for folders in NATIVE_INSTALLS.values() for folder in folders]
    package_folders = [f"{prefix}/lib/node_modules" for prefix in NODE_PREFIXES] + list(PACKAGE_FOLDERS)
    places += [str(home / folder / package) for folder in package_folders for package in packages]
    command_folders = [f"{prefix}/bin" for prefix in NODE_PREFIXES] + list(COMMAND_FOLDERS)
    places += [str(home / folder / command) for folder in command_folders for command in commands]
    return tuple(dict.fromkeys(places))
