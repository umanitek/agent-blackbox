"""Strict home's place lists and its profile lines (see the package doc). Every list is relative to
the home folder; a drift test runs each re-opened entry's workload in a real sandbox.
"""

from __future__ import annotations

import os
import re
import sys
from pathlib import Path

from .......kernel import constants
from .......kernel.agent_hosts import BY_ID, HERMES_ID
from .......kernel.protected_defaults import HOME_SIGN_INS
from ....permissions import Allowances
from ..sbpl import quote, tagged

PERMISSION = "home-files"
SIGN_INS = "tool-sign-ins"
#: The launcher puts the started-in folder's rule on this line (``launch/strict_home.py``).
PROJECT_MARK = "; strict-home-project"
#: The operations strict home refuses and re-opens: the same in the deny and the allow (LES-262).
READ_OPS = "file-read-data file-read-xattr"
WRITE_OPS = "file-write*"
#: Where tools write besides the project, each with the workload that needed it (measured 2026-12-14).
WRITABLE = (
    "Library/Caches",                 # pip; Claude Code's claude-cli-nodejs
    ".cache",                         # uv's cache and its lock
    ".npm",                           # npm install
    ".cargo/registry", ".cargo/git",  # cargo build
    ".cargo/.package-cache", ".cargo/.package-cache-mutate", ".cargo/.global-cache",   # cargo's locks and cleanup
    ".rustup",                        # rustup
    ".local/share/uv",                # uv's own Pythons
    "Library/Python",                 # pip install --user
)
#: Hidden entries re-opened for reading, each with what needed it.
READABLE = (
    ".gitconfig", ".config/git",                                   # git commit: name and email
    ".zshenv", ".zshrc", ".zprofile", ".zlogin", ".bashrc", ".bash_profile", ".profile", ".inputrc",   # shells
    ".ssh/config", ".ssh/known_hosts", ".colima/ssh_config", ".orbstack/ssh/config",   # ssh (its Includes); never keys
    ".local",                                                      # ~/.local/bin launchers, node, uv (share/state below)
    ".cargo", ".rustup", ".npm", ".cache",                          # cargo, rustup, npm and uv
    ".nvm", ".pyenv", ".rbenv", ".bun", ".deno", ".volta", ".asdf", ".sdkman",   # version managers on PATH
)
#: Inside re-opened entries, closed again: secrets and other programs' data.
RESEALED = (".cargo/credentials", ".cargo/credentials.toml", ".cache/gh", ".cache/huggingface", ".local/share",
            ".local/state")
#: Re-opened after :data:`RESEALED` (read and write).
REOPENED = (".local/share/uv",)
#: An agent's own folders beyond its catalogue ``signs`` (read and write).
OWN_EXTRA = {
    "claude-code": (".local/share/claude", ".local/state/claude", ".config/claude", ".cache/claude"),
}
#: Claude Code's settings file and its lock and backups beside it in the home folder.
CLAUDE_JSON = r"\.claude\.json(\.[^/]*)?"
KIND = PERMISSION
#: What the agents' hook is, in Blackbox's ``agent-hooks`` folder: its launcher, the runner and the modules it imports, the
#: dashboard lookup, where the plugin is, and the running dashboard's record. By NAME, never the folder: the agents'
#: timelines and state lie beside them. A test holds this equal to what an install writes.
HOOK_FILES = ("python", "runner.py", "upgrade_window.py", "answers.py", "identity.py", "judge_here.py", "judge_apart.py", "tool_shapes.py",
              "verdict_here.py", "dashboard_lookup.py", "judge-here.json", "dashboard.json")
#: Blackbox's own copy of its saved settings, in its home (``kernel.config_values.entry_snapshot``; never the AI reviewer's key).
SETTINGS_COPY = "settings-snapshot.json"


def own_folders(agent: str, home: str) -> tuple[str, ...]:
    """*agent*'s own folders, absolute (every known agent's for the shared profile, ``agent`` ""):
    its catalogue ``signs`` inside the home folder, :data:`OWN_EXTRA`, and Hermes' home for Hermes."""
    agents = (agent,) if agent else (*BY_ID, HERMES_ID)
    found: list[str] = []
    for each in agents:
        if each == HERMES_ID:
            found.append(str(constants.hermes_home()))
            continue
        host = BY_ID.get(each)
        names = (*(host.signs if host else ()), *OWN_EXTRA.get(each, ()))
        found += [os.path.join(home, name) for name in names if not name.startswith("/")]
    return tuple(dict.fromkeys(found))


def _engine_folders() -> tuple[str, ...]:
    """What of Blackbox's own the agent reads inside the sandbox (read only; the rest of Hermes' home stays closed to
    other agents):
    - for its hooks: the engine's interpreter, the plugin and Hermes' plugin folder;
    - the commands Blackbox puts first on its PATH (the launchers and ``sandbox-tools``: ps, npm, open, sudo …). Closed,
      each ended with "Operation not permitted", and nothing the person is asked about could be asked (BB-347). They are
      generated scripts that hold no secret;
    - the empty folder git takes as its template."""
    from ....layout import home as sandbox_home, launcher_dir   # lazy, both: they import this platform
    from ..launchers import GIT_TEMPLATE_FOLDER
    plugin = Path(__file__).resolve().parents[6]   # plugins/blackbox
    return tuple(dict.fromkeys(os.path.realpath(path) for path in (
        sys.prefix, sys.base_prefix, str(plugin), str(constants.hermes_home() / "plugins"), str(launcher_dir()),
        str(sandbox_home() / GIT_TEMPLATE_FOLDER))))


def _hook_lines() -> list[str]:
    """What the agent's hook reads to start and to judge a call (read only). WHY (BB-346): closed, the hook ended with
    "Operation not permitted" before it ran, which an agent takes for "go on", so no tool call was checked, in Block mode too.
    The folder itself is opened to be listed (names only: Python looks its modules up there). The settings copy tells a hook
    that judges alone, the dashboard being down, the person's mode (without it: Audit); the settings file stays closed."""
    folder = os.path.realpath(constants.blackbox_home() / "agent-hooks")
    files = (folder, *(os.path.join(folder, name) for name in HOOK_FILES),
             os.path.realpath(constants.blackbox_home() / SETTINGS_COPY))
    return [f"(allow {READ_OPS} " + " ".join(f"(literal {quote(path)})" for path in files) + ")"]


def _regex_body(text: str) -> str:
    return re.escape(text).replace('"', '\\"')


def _paths(home: str, names: tuple[str, ...]) -> str:
    return " ".join(f"(subpath {quote(os.path.join(home, name))})" for name in names)


def home_lines(allowances: Allowances, home: str = "") -> list[str]:
    """Strict home's rules for *allowances*' agent ([] unless :data:`PERMISSION` is refused), and the
    marker line the launcher replaces with the started-in folder's rule."""
    if PERMISSION not in allowances.refused:
        return []
    home = home or os.path.realpath(os.path.expanduser("~"))
    dotted = f'(regex #"^{_regex_body(home)}/\\.")'
    own = " ".join(f"(subpath {quote(path)})" for path in own_folders(allowances.agent, home))
    claude = f' (regex #"^{_regex_body(home)}/{CLAUDE_JSON}$")' if allowances.agent in ("", "claude-code") else ""
    engine = " ".join(f"(subpath {quote(path)})" for path in _engine_folders())
    lines = tagged([f"(deny {WRITE_OPS} (subpath {quote(home)}))", f"(deny {READ_OPS} {dotted})"], KIND)
    lines += [f"(allow {WRITE_OPS} {_paths(home, WRITABLE)})", f"(allow {READ_OPS} {_paths(home, READABLE)} {engine})", *_hook_lines()]
    lines += tagged([f"(deny {READ_OPS} {WRITE_OPS} {_paths(home, RESEALED)})"], KIND)
    lines += [f"(allow {READ_OPS} {WRITE_OPS} {_paths(home, REOPENED)})"]
    lines += [f"(allow {READ_OPS} {WRITE_OPS} {own}{claude})"] if own or claude else []
    if SIGN_INS not in allowances.refused:
        signed = " ".join(f"(subpath {quote(os.path.join(home, name[2:]))})" for name in HOME_SIGN_INS)
        lines.append(f"(allow {READ_OPS} {signed})")   # read only: a written sign-in could name a helper that runs later
    return [*lines, PROJECT_MARK]


__all__ = ["CLAUDE_JSON", "HOOK_FILES", "OWN_EXTRA", "PERMISSION", "PROJECT_MARK", "READABLE", "READ_OPS", "REOPENED", "RESEALED", "SIGN_INS",
           "WRITABLE", "WRITE_OPS", "home_lines", "own_folders"]
