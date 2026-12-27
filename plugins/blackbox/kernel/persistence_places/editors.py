"""The editor family: every place a code editor runs something from later, in ONE list (LES-207).

WHY (the review of 76a5ec475e): an editor runs what its settings name (a terminal profile, a task, a formatter's
path, an MCP server) and the extensions in its extension folder, the next time the person opens it — as the person,
outside every sandbox. Listing one settings file per editor missed the rest of the same class: profiles' settings,
``User/mcp.json`` and ``tasks.json``, Cursor's and Windsurf's own MCP files, the extension folders, an extension
installed by command, Flatpak VS Code. Each :class:`Editor` names its places; ``run_later`` and the startup places
derive every list from :data:`EDITORS`, and a test holds each editor to all of them.

A placeholder (Linux's sandbox, a missing file it must cover) is made only for an editor on the machine
(:func:`present`): a pre-made ``~/.config/Code`` would greet a later install (the Linux engineer's note).

Usage::

    files("macos")        # every editor's User/settings.json, mcp.json, tasks.json on macOS (``{home}`` templates)
    installs_extension(["--install-extension", "x.vsix"])   # True
    present("/home/a/.config/Code/User/settings.json", "/home/a")   # True only when ~/.config/Code exists
"""

from __future__ import annotations

import glob as glob_module
import os
from dataclasses import dataclass


@dataclass(frozen=True)
class Editor:
    """One editor: its settings folders on *macos* and *linux* (``{home}`` templates; each holds ``User/``), its
    *extensions* folder, the *command* that installs an extension, and its own *mcp* files (every OS)."""

    name: str
    macos: tuple[str, ...]
    linux: tuple[str, ...]
    extensions: str
    command: str
    mcp: tuple[str, ...] = ()


_SUPPORT = "{home}/Library/Application Support"
EDITORS = (
    Editor("Code", (f"{_SUPPORT}/Code",), ("{home}/.config/Code", "{home}/.var/app/com.visualstudio.code/config/Code"),
           "{home}/.vscode/extensions", "code"),
    Editor("Code - Insiders", (f"{_SUPPORT}/Code - Insiders",), ("{home}/.config/Code - Insiders",),
           "{home}/.vscode-insiders/extensions", "code-insiders"),
    Editor("VSCodium", (f"{_SUPPORT}/VSCodium",), ("{home}/.config/VSCodium", "{home}/.var/app/com.vscodium.codium/config/VSCodium"),
           "{home}/.vscode-oss/extensions", "codium"),
    Editor("Cursor", (f"{_SUPPORT}/Cursor",), ("{home}/.config/Cursor",), "{home}/.cursor/extensions", "cursor",
           ("{home}/.cursor/mcp.json",)),
    Editor("Windsurf", (f"{_SUPPORT}/Windsurf",), ("{home}/.config/Windsurf",), "{home}/.windsurf/extensions", "windsurf",
           ("{home}/.codeium/windsurf/mcp_config.json",)),
)
#: The files in an editor's ``User`` folder it runs something from, and the same in every profile.
USER_FILES = ("settings.json", "mcp.json", "tasks.json")
COMMANDS = frozenset(editor.command for editor in EDITORS)
EXTENSION_FOLDERS = tuple(editor.extensions for editor in EDITORS)
_INSTALL = "--install-extension"


def files(system: str) -> tuple[str, ...]:
    """Every editor's ``User`` files on *system* (``macos`` / ``linux``)."""
    return tuple(f"{root}/User/{name}" for editor in EDITORS for root in getattr(editor, system) for name in USER_FILES)


def profile_globs(system: str) -> tuple[str, ...]:
    """The same files in every profile (``User/profiles/<id>/``), as wildcards."""
    return tuple(f"{root}/User/profiles/*/{name}" for editor in EDITORS for root in getattr(editor, system) for name in USER_FILES)


def existing_profile_files(home: str, closed: tuple[str, ...]) -> list[str]:
    """Every file of the wildcards *closed* names (:func:`profile_globs` of Linux, filled for *home*), there or not, in each
    profile folder there now: a wildcard closes only what exists, so a file a profile lacks needs a placeholder. A linked
    folder is left out: a placeholder is never made through a link."""
    wanted = [pattern for template in profile_globs("linux") if (pattern := template.replace("{home}", home.rstrip("/"))) in closed]
    return [os.path.join(folder, os.path.basename(pattern)) for pattern in wanted
            for folder in sorted(glob_module.glob(os.path.dirname(pattern))) if os.path.isdir(folder) and not os.path.islink(folder)]


def mcp_files() -> tuple[str, ...]:
    """The editors' own MCP files (every OS)."""
    return tuple(path for editor in EDITORS for path in editor.mcp)


def installs_extension(rest: list[str]) -> bool:
    """True when an editor command's words *rest* install an extension (``--install-extension x`` / ``=x``)."""
    return any(word == _INSTALL or word.startswith(_INSTALL + "=") for word in rest)


def _places() -> tuple[tuple[str, str, bool], ...]:
    """``(place, editor folder, whole tree)`` for every editor place: its ``User`` folder (the files in it and
    its profiles), its extension folder (all in it) and each MCP file; the editor folder is the one whose
    existence says the editor is on the machine. Nothing else under an editor's folder is one (``~/.cursor``
    also holds the Cursor CLI's own hook config)."""
    return (*((f"{root}/User", root, True) for editor in EDITORS for root in (*editor.macos, *editor.linux)),
            *((editor.extensions, os.path.dirname(editor.extensions), True) for editor in EDITORS),
            *((path, os.path.dirname(path), False) for editor in EDITORS for path in editor.mcp))


def present(path: str, home: str) -> bool:
    """False only for an editor's place (:func:`_places`) whose editor folder is missing in *home*: no
    placeholder is made for an editor that is not on the machine."""
    base = home.rstrip("/")
    for place, folder, tree in _places():
        place, folder = place.replace("{home}", base), folder.replace("{home}", base)
        if path == place or (tree and path.startswith(place + "/")):
            return os.path.isdir(folder)
    return True


__all__ = ["COMMANDS", "EDITORS", "EXTENSION_FOLDERS", "USER_FILES", "Editor", "existing_profile_files", "files", "installs_extension", "mcp_files",
           "present", "profile_globs"]
