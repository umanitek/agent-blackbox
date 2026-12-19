"""Hermes's commands in the person's ``~/.local/bin``: which of them are this install's, and the person's own
that the installer moved aside.

An install publishes ``hermes`` and ``hermes-acp`` there. The install manifest names the places, and what is
there when ``blackbox uninstall`` runs can be something else: another Hermes, a file put back by hand. So a
command is this install's only while it leads into a folder the install made (:func:`not_ours`).

A launcher already there whose program was gone is moved beside itself first (``hermes.before-blackbox``,
KI-714) and listed (``set-aside <command> <kept as>``). With the Hermes host removed the place is free again,
so the file goes back under its own name. Wherever it can not go back it is named, never deleted.

Usage::

    not_ours(home, manifest.host)            # listed commands that are the person's now
    remove_into(home, folders, report)       # every Hermes command that led into a removed folder
    files = read_entry(parts, safe)          # from install_manifest.read
    put_back(files, report)                  # after the host was removed
    kept_lines(files)                        # the host stays: where each one is
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Callable, NamedTuple, Optional

from ..kernel.bounded_files import read_small_text

#: Hermes republishes them when it starts (``hermes_cli/_launchers.py``, ``expose_cli``), so one may be
#: written AFTER the install — round 6 saw ``hermes-agent`` rewritten by the uninstall's own Hermes and left
#: pointing into the removed checkout.
HERMES_COMMANDS = ("hermes", "hermes-agent", "hermes-acp")
MAX_LAUNCHER_BYTES = 4096
#: The manifest's word for a file moved aside.
KIND = "set-aside"


def _points_into(command: Path, folders: tuple[Path, ...]) -> bool:
    """Whether the small launcher *command* (a shim or a link) leads into one of *folders*."""
    if command.is_symlink():
        target = os.path.realpath(command)
        return any(target == str(folder) or target.startswith(str(folder) + os.sep) for folder in folders)
    text = read_small_text(str(command), MAX_LAUNCHER_BYTES, nofollow=True) if command.is_file() else None
    return bool(text) and any(str(folder) + os.sep in text for folder in folders)


def leading_into(home: Path, folders: tuple[Path, ...]) -> tuple[Path, ...]:
    """Hermes's commands in ``~/.local/bin`` that lead into one of *folders*."""
    commands = (home / ".local" / "bin" / name for name in HERMES_COMMANDS)
    return tuple(command for command in commands
                 if (command.is_file() or command.is_symlink()) and _points_into(command, folders))


def remove_into(home: Path, folders: tuple[Path, ...], report: list[str]) -> None:
    """Each of Hermes's commands that leads into a removed host folder."""
    for command in leading_into(home, folders):
        command.unlink(missing_ok=True)
        report.append(f"removed {command} (it ran the Hermes just removed)")


def not_ours(home: Path, host: tuple[Path, ...]) -> tuple[Path, ...]:
    """The Hermes commands *host* lists that are there but lead into none of the install's other places."""
    places = tuple(home / ".local" / "bin" / name for name in HERMES_COMMANDS)
    folders = tuple(path for path in host if path not in places)
    return tuple(path for path in host if path in places and os.path.lexists(path) and not _points_into(path, folders))


class SetAside(NamedTuple):
    """One file: the *command* it was, and the name it is *kept* under beside it."""

    command: Path
    kept: Path


def read_entry(parts: list[str], safe: Callable[[str], Optional[Path]]) -> Optional[SetAside]:
    """The manifest line *parts* as a :class:`SetAside`; None unless both paths pass *safe* and the
    second is a name in the same folder that starts with the first."""
    if len(parts) != 3 or parts[0] != KIND:
        return None
    command, kept = safe(parts[1]), safe(parts[2])
    if command is None or kept is None or kept.parent != command.parent or not kept.name.startswith(command.name + "."):
        return None
    return SetAside(command, kept)


def put_back(files: tuple[SetAside, ...], report: list[str]) -> None:
    """Each kept file back under its own name when nothing is there now; otherwise named. Of several
    kept for one command the first is the person's own, so it is the one that goes back."""
    for item in files:
        if not os.path.lexists(item.kept):
            continue
        if os.path.lexists(item.command):
            report.append(f"kept {item.kept}: your earlier {item.command.name} command, moved aside by the install")
            continue
        try:
            os.rename(item.kept, item.command)
        except OSError as error:
            report.append(f"kept {item.kept}: your earlier {item.command.name} command could not be put back ({error.strerror})")
            continue
        report.append(f"put your earlier {item.command} back")


def kept_lines(files: tuple[SetAside, ...]) -> list[str]:
    """Where each kept file is, for an uninstall that leaves the Hermes host."""
    return [f"Your earlier {item.command.name} command, which the install moved aside, is {item.kept}."
            for item in files if os.path.lexists(item.kept)]


__all__ = ["KIND", "SetAside", "kept_lines", "leading_into", "not_ours", "put_back", "read_entry", "remove_into"]
