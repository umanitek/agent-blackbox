"""Which places the Linux sandbox closes as a whole folder, and which no agent starts without.

A cover is a mount on one file. When a program outside saves that file, the cover goes with the old one
and the launcher has to close the new one (``helper/src/platform/linux/sandbox/covers.rs``). A folder's
cover is not touched by a save inside it, so closing the folder is the better way wherever it can be done:

* :func:`read_only_folders` — settings folders with nothing in them an agent needs to write, where a
  program runs what is in them later (:data:`READ_ONLY`);
* :func:`hidden_folders` — folders that hold the person's shell history and little else (:data:`HIDDEN`);
  one where people also keep plugins is hidden only while the history is all it holds
  (:data:`HIDDEN_WHILE_ALONE`). A read-only folder does nothing for a hidden file in it.

A folder that is a link is left to the covers of its files: the folder it points at (a dotfiles
repository) may be the agent's own work. Not here, because an agent or its tools write beside the closed
file: the home folder, ``~/.config``, ``~/.ssh``, Hermes' homes, every agent's and editor's own folder.
Not here either, by the manager's decision: the browsers' profiles, whose reading would be lost whole.

:func:`must_close` names what no agent may start without (``must-close`` lines): should the kernel refuse
to close one, the launcher starts nothing, unless the person accepted that place. Every other place is
said on screen and recorded, and the agent starts.

Usage::

    read_only_folders("/home/me")    # ("/home/me/.config/git", …)
    must_close(places, "/home/me")   # [("must-close", "/home/me/.hermes/config.yaml"), …]
"""

from __future__ import annotations

import os

from .......kernel import protected_defaults
from .... import own_places
from ....places import Places

#: Closed to changes as a whole. What it costs inside the sandbox: an agent can not add a file beside the
#: settings (a git ignore list, a tmux plugin, a window manager's script); reading all of it stays.
READ_ONLY: tuple[str, ...] = (".config/git", ".config/tmux", ".config/i3", ".config/sway", ".config/hypr", ".config/openbox",
                              ".config/irb", ".config/pry", ".config/gdb", ".config/ghc", ".config/dconf",
                              ".config/plasma-workspace", ".config/systemd", ".copilot/hooks", ".config/opencode/plugin",
                              ".config/opencode/plugins/blackbox", "Documents/Cline/Hooks", "Documents/Cline/Plugins")
#: Hidden as a whole: atuin's and mcfly's history stores, bash's history places, snapd's store login.
HIDDEN: tuple[str, ...] = (".local/share/atuin", ".local/share/mcfly", ".local/share/bash", ".local/state/bash", ".snap")
#: Hidden while the history is all it holds: zsh's history places, where plugins and caches live too.
#: The name is a beginning: zsh saves through ``history.new`` and locks with ``history.LOCK`` beside it.
HIDDEN_WHILE_ALONE: dict[str, str] = {".local/share/zsh": "history", ".local/state/zsh": "history"}


def _plain(home: str, names: tuple[str, ...]) -> tuple[str, ...]:
    """*names* under *home*, without the ones reached through a link."""
    paths = [os.path.join(home, name) for name in names]
    return tuple(path for path in paths if os.path.realpath(path) == path)


def read_only_folders(home: str) -> tuple[str, ...]:
    return _plain(home, READ_ONLY)


def apart(lines: list[str], whole: tuple[str, ...], folders: tuple[str, ...]) -> list[str]:
    """The policy *lines* without the ones that close a single FILE to changes inside one of *whole* (each
    closed to changes as a folder): that file's own cover would only be lost, and recorded, at every save.
    A line for one of *folders* (the startup folders) stays: a folder's cover is not lost by a save."""
    def single(line: str) -> bool:
        directive, _, path = line.partition(" ")
        return directive in ("ro-file", "startup-ro") and path not in folders and any(path.startswith(folder + "/") for folder in whole)
    return [line for line in lines if not single(line)]


def whole(home: str) -> list[tuple[str, str]]:
    """``(directive, path)`` of the folders closed whole, and a ``pin`` on every folder above each up to the home
    folder. WHY the pins: a parent moved aside, with a prepared folder of the same name put in its place, would
    leave the person's tools reading the prepared one, and the launcher would cover it as if it were theirs."""
    read_only, hidden = read_only_folders(home), hidden_folders(home)
    above = [parent for folder in (*read_only, *hidden) for parent in _above(folder, home)]
    return [*(("ro", path) for path in read_only), *(("hide-dir", path) for path in hidden), *(("pin", path) for path in dict.fromkeys(above))]


def _above(folder: str, home: str) -> list[str]:
    out, parent = [], os.path.dirname(folder)
    while parent.startswith(home.rstrip("/") + "/"):
        out.append(parent)
        parent = os.path.dirname(parent)
    return [*out, home]


def hidden_folders(home: str) -> tuple[str, ...]:
    return _plain(home, HIDDEN + tuple(name for name, beginning in HIDDEN_WHILE_ALONE.items() if _holds_only(os.path.join(home, name), beginning)))


def _holds_only(folder: str, beginning: str) -> bool:
    try:
        return all(name.startswith(beginning) for name in os.listdir(folder))
    except OSError:
        return False   # not there, or not readable: nothing to hide whole


def must_close(places: Places, home: str) -> list[tuple[str, str]]:
    """``(directive, path)`` of every place no agent starts without: Blackbox's own, every agent's hook
    files and settings, and what is hidden because the person protects it or because it is a credential.
    WHY every protected item: a wallet's folder the person protects looks like any other. Not the shell
    histories, nor the browsers' stores. A place closed by its folder is named by that folder."""
    histories = {os.path.realpath(os.path.join(home, name)) for name in protected_defaults.SHELL_HISTORY}
    hooks = {form for path in (*own_places.hook_configs(), *own_places.settings_files()) for form in (os.path.normpath(path), os.path.realpath(path))}
    whole = read_only_folders(home)
    files = [next((folder for folder in whole if path.startswith(folder + "/")), path) for path in places.no_write_files if path in hooks]
    paths = [*places.no_write, places.canary, *files, *places.denied_folders, *(path for path in places.denied_files if path not in histories)]
    globs = [*places.no_write_globs, *(glob for glob in places.denied_globs if glob not in histories)]
    return [("must-close", path) for path in dict.fromkeys(paths) if path] + [("must-close-glob", glob) for glob in globs]


__all__ = ["HIDDEN", "HIDDEN_WHILE_ALONE", "READ_ONLY", "apart", "hidden_folders", "must_close", "read_only_folders", "whole"]
