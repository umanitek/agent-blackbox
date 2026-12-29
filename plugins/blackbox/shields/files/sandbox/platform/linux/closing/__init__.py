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

:func:`local_databases` names where a local database listens besides its port: closed in every sandbox.

Usage::

    read_only_folders("/home/me")    # ("/home/me/.config/git", …)
    must_close(places, "/home/me")   # [("must-close", "/home/me/.hermes/config.yaml"), …]
"""

from __future__ import annotations

import dataclasses
import os

from .......kernel import protected_defaults, shell_path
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
#: The folders that hold nothing but a local database's sockets, locks and process numbers: Postgres', MySQL's and
#: MariaDB's (openSUSE's name last). WHY whole: a restarted server makes a new socket file, and a folder's cover stays.
DATABASE_FOLDERS: tuple[str, ...] = ("/run/postgresql", "/var/run/postgresql", "/run/mysqld", "/var/run/mysqld", "/run/mysql", "/var/run/mysql")
#: The databases' default socket files in a folder with other things in it: MySQL's and MariaDB's on Fedora and RHEL (the X
#: protocol's too), and each server's own default in ``/tmp``. A database set up to keep its socket elsewhere is not covered.
DATABASE_SOCKETS: tuple[str, ...] = ("/var/lib/mysql/mysql*.sock", "/tmp/.s.PGSQL.*", "/tmp/mysql*.sock",   # no-tmp: ok — servers' own places
                                     "/tmp/mariadb*.sock", "/tmp/mongodb-*.sock")   # no-tmp: ok — servers' own places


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


def local_databases() -> list[tuple[str, str]]:
    """``(directive, path)`` closing every local database's default socket. WHY no permission opens them: a database works
    with its own rights, not the agent's, so the person decides by its port ("Services on this computer"), never by its file."""
    return [*(("hide-dir", path) for path in DATABASE_FOLDERS), *(("hide-socket-glob", glob) for glob in DATABASE_SOCKETS)]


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


#: The sandbox permission that, let through, leaves the shell startup files open (DEC-261; the catalogue's id).
SHELL_STARTUP_PERMISSION = "shell-startup"


def shell_startup_open(places: Places, lifted: frozenset[str], home: str) -> Places:
    """*places* without the shell's own start files in *home* when *lifted* lets ``shell-startup`` through (DEC-261:
    open by default, the person may ask or block). Exactly ``shell_path.shell_start_files(home)`` opens — zsh's,
    bash's, ``~/.profile`` and fish's ``config.fish``, each by its literal path, and only one whose real path is that
    literal path under the real home (K7: the kernel's ONE rule) — taken out of the lists that would close it (startup
    and read-only files), so no ``startup-ro``, ``ro-file``, placeholder or must-close line names it.

    A start file that is a link, or sits under a linked folder, is not on that list: it stays closed, and
    ``sandbox.path_guard`` records its HIGH (``shell_path.linked_start_files``). Nothing else opens (G2 / D2): the
    editors' start files and folders, fish's ``conf.d``, every glob and folder, a shell-named file outside *home*, and
    every agent's hook settings file (self-protection). WHY not Blackbox's own line: a file is writable or not; that
    line is the restore's (DEC-265)."""
    if SHELL_STARTUP_PERMISSION not in lifted:
        return places
    opened = shell_path.shell_start_files(home)
    return dataclasses.replace(places, **{name: tuple(path for path in getattr(places, name) if path not in opened)
                                          for name in ("startup_files", "no_write_files")})


__all__ = ["DATABASE_FOLDERS", "DATABASE_SOCKETS", "HIDDEN", "HIDDEN_WHILE_ALONE", "READ_ONLY", "SHELL_STARTUP_PERMISSION", "apart", "hidden_folders", "local_databases", "must_close", "read_only_folders", "shell_startup_open", "whole"]
