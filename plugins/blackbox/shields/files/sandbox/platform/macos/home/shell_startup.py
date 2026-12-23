"""The person's shell startup files left open to an agent where ``shell-startup`` allows it (DEC-261).
``profile._write_closed`` calls it before rendering the never-list's write refusals.

What opens is the shell's own start files, by full path (:func:`opened_paths`): ``shell_path.STARTUP_FILES``
in the person's home (zsh's, bash's, ``~/.profile``) and fish's ``~/.config/fish/config.fish``. Never an editor's
start files (``~/.vimrc``, ``~/.config/nvim``, ``~/.ipython`` …) and never a folder (fish's ``conf.d``): a folder
opened to writes lets new start files be created in it (the 1.9.1 re-review, G2). Every folder pin stays, so a
protected item inside a startup folder can not be renamed out from under its rule (G3); only an opened file's
own pin goes, so an atomic rewrite (written beside, renamed over, as ``sed -i`` does) works.

Only a start file's OWN path opens, never the path it resolves to, and a start file that is a link stays closed
(:func:`linked_start_files` names it; the HIGH record is ``sandbox.path_guard``'s, on its beat, not this sync's). WHY: the
re-review (High): a link planted at ``~/.zshrc`` made the profile open the link's target — an agent's hook settings — to
writes.

Usage::

    without_shell_startup(places)   # places, minus the shell's own start files in its write and rename lists
"""

from __future__ import annotations

import os
from dataclasses import replace
from pathlib import Path
from typing import Optional

from .......kernel import shell_path
from ....places import Places

#: The permission whose allow puts it in ``Allowances.lifted`` and opens the files (DEC-261; Linux names the same).
SHELL_STARTUP_PERMISSION = "shell-startup"


def _start_files(home: Optional[str]) -> frozenset[str]:
    """Each start file's own path, under the home as given and under the home resolved, never the file resolved: the
    ONE list every OS's profile opens (``kernel.shell_path.shell_start_files``)."""
    return shell_path.shell_start_files(home or os.path.expanduser("~"))


def linked_start_files(home: Optional[str] = None) -> tuple[str, ...]:
    """The start files that are links (under the home as given), sorted: kept closed. The one list is the kernel's
    (``shell_path.linked_start_files``), the same the path guard's beat records HIGH."""
    return tuple(sorted(str(path) for path in shell_path.linked_start_files(Path(home or os.path.expanduser("~")))))


def opened_paths(home: Optional[str] = None) -> frozenset[str]:
    """The files the opening covers: each start file's own path that is not a link (the kernel's list leaves links
    off; a link planted between that read and this one is still left closed)."""
    return frozenset(path for path in _start_files(home) if not os.path.islink(path))


def without_shell_startup(places: Places, home: Optional[str] = None) -> Places:
    """*places* without :func:`opened_paths` in its write lists and their own rename pins; everything else stays, a
    linked start file and its target included (recorded HIGH by ``sandbox.path_guard``'s beat, never by this sync)."""
    opened = opened_paths(home)

    def kept(paths: tuple[str, ...]) -> tuple[str, ...]:
        return tuple(path for path in paths if path not in opened)
    return replace(places, no_write_files=kept(places.no_write_files), startup_files=kept(places.startup_files),
                   startup_folders=kept(places.startup_folders), startup_globs=kept(places.startup_globs),
                   no_rename=kept(places.no_rename))


__all__ = ["SHELL_STARTUP_PERMISSION", "linked_start_files", "opened_paths", "without_shell_startup"]
