"""The shells' own start files in a home, by their literal paths: the ONE list every OS's sandbox profile opens while
``shell-startup`` allows it (DEC-261; security review G2/D2), and the start files that may NOT be opened because a link
sits at or above them (J1/J6, K7), named for a HIGH record by ``sandbox.path_guard``.

Usage::

    shell_start_files("/Users/me")            # frozenset of literal paths, none reached through a link
    linked_start_files(Path("/Users/me"))     # [Path] of the start files a link reaches
"""

from __future__ import annotations

import os
from pathlib import Path

#: Every file zsh or bash reads when it starts (or, ``.zlogout`` / ``.bash_logout``, when a login
#: shell ends): one written into could undo the block (a PATH line after it, or ``ZDOTDIR`` pointing
#: zsh at other files) or runs a line later, so the agent sandbox may write none of them. Linux round
#: L1: an agent's line in ``~/.bash_logout`` passed the hooks.
STARTUP_FILES = (".zshrc", ".zshenv", ".zprofile", ".zlogin", ".zlogout", ".bashrc", ".bash_profile", ".bash_login",
                 ".profile", ".bash_logout")
#: fish's own start file, home-relative (its ``conf.d`` FOLDER is not one: a folder opened lets new files in).
FISH_START_FILE = ".config/fish/config.fish"


def shell_start_files(home: str) -> frozenset[str]:
    """Exactly the shell's own start files in *home*: zsh's, bash's and ``~/.profile`` (:data:`STARTUP_FILES`) and fish's
    ``config.fish``, by full path, in the home as written and in the home its own links resolve to (``/var`` is
    ``/private/var`` on macOS). These are what an open ``shell-startup`` (DEC-261) leaves writable in a sandbox profile,
    on every OS — one list (security review G2 / D2): the editors' start files and folders, fish's ``conf.d`` and a
    shell-named file anywhere else are not among them, unlike the wider name match ``persistence_places.is_shell_startup``
    the hooks judge by. A start file's OWN link is never followed (G1): a ``~/.zshrc`` an agent replaced with a link to a
    hook config must not put that config on the list. A start file that IS a link now is left off altogether (security
    review J1/J6: a rule built from that path would bind to the link's target, on Linux): it stays closed, and
    :func:`linked_start_files` names it for a HIGH record."""
    real_home = os.path.realpath(home).rstrip("/")
    homes = dict.fromkeys((home.rstrip("/"), real_home))
    kept = {name for name in (*STARTUP_FILES, FISH_START_FILE) if _unlinked(real_home, name)}
    return frozenset(os.path.join(root, name) for root in homes for name in kept)


def _unlinked(real_home: str, name: str) -> bool:
    """True when start file *name* resolves to its literal path under the real home: no link at any level between
    (the file itself, or a folder above it such as ``~/.config/fish``: security review J1/J6, K7)."""
    literal = os.path.join(real_home, name)
    return os.path.realpath(literal) == literal


def linked_start_files(home: Path) -> list[Path]:
    """The shells' own start files in *home* that are links now, or sit under a linked folder: left off :func:`shell_start_files`, never followed,
    to be recorded HIGH (one shared path for every OS: ``sandbox.path_guard`` reports them on its beat)."""
    real_home = os.path.realpath(home).rstrip("/")
    return [home / name for name in (*STARTUP_FILES, FISH_START_FILE) if not _unlinked(real_home, name)]


__all__ = ["FISH_START_FILE", "STARTUP_FILES", "linked_start_files", "shell_start_files"]
