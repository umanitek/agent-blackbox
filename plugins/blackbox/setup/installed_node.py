"""The DKG node this machine already has, so ``blackbox setup`` uses it and never starts a second one (BB-249).

Where the node is comes from the ``dkg_home`` and ``dkg_url`` the installer recorded in Blackbox's saved settings
(``kernel.config``). When they name no node that is there (a new or replaced config.yaml), the node's service
definition says it (``sync.node_service.definitions``; not on Windows, where it can not be read). The one-line installer keeps the node in its checkout, setup keeps it in Blackbox's
home; the installer script works from the folder that HOLDS ``.dkg``, so that folder is what this answers.

Usage::

    node = installed_node.find()        # None: no node of Blackbox's is installed
    node.root, node.home, node.port     # ~/agent-blackbox, ~/agent-blackbox/.dkg, 9320

:class:`NodeUnclear` is raised, with what to tell the person, when it can not be told whether there is one: setup
then stops before it changes anything, because the other answer would start a second node.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Mapping, Optional
from urllib.parse import urlsplit

from .. import sync
from ..kernel import config, constants, yaml_files

#: The node folder's name under the folder the installer works from.
NODE_FOLDER = ".dkg"
#: The installer writes this into a node it sets up (``sync/process_limits``; ``uninstall`` reads it too).
OUR_MARKER = "blackbox-process-limits.json"
#: Any one of these in a folder makes it a node's (the installer's ``blackbox_has_dkg_state``).
_STATE_FILES = ("config.json", "auth.token")
_LOOPBACK = ("127.0.0.1", "localhost", "::1")


class NodeUnclear(Exception):
    """It can not be told whether Blackbox's node is installed; the text is for the person."""


@dataclass(frozen=True)
class InstalledNode:
    """Blackbox's node on this machine: the folder that holds its ``.dkg``, and its recorded port (None: not recorded)."""

    root: Path
    port: Optional[int]

    @property
    def home(self) -> Path:
        return self.root / NODE_FOLDER


def default_root() -> Path:
    """Where setup puts the node on a machine that has none."""
    return constants.blackbox_home() / "node"


def find() -> Optional[InstalledNode]:
    """The node the saved settings name, else the one its service definition names, when it is there and Blackbox
    set it up.

    WHY the file is read plainly: Hermes's own loader writes a ``backups`` folder beside a damaged one, and
    nothing may change before setup knows it can go on."""
    settings = constants.hermes_root() / "config.yaml"
    try:
        entry = yaml_files.blackbox_entry(yaml_files.load_for_edit(settings))
    except (yaml_files.UnreadableYaml, OSError) as exc:
        raise NodeUnclear(f"{settings} can not be read, so it can not be told where Blackbox's DKG node is. "
                          "Nothing was changed. Repair the file, then run setup again.") from exc
    home = config.dkg_home(entry)
    if not _is_usable(home):
        return _named_by_service()
    if _is_ours(home, (str(entry.get("dkg_bin") or "").strip(),)):
        return InstalledNode(root=home.parent, port=_port(entry) or _own_port(home))
    raise NodeUnclear(f"Blackbox's settings name a DKG node that Blackbox did not set up: {home}. Setup will not start a "
                      "second one beside it. To have Blackbox set up its own, remove dkg_home and dkg_url from "
                      f"plugins.entries.blackbox in {settings}, then run setup again.")


def _named_by_service() -> Optional[InstalledNode]:
    """The node the service definitions name; None when there is none, or its folder holds no node any more."""
    homes: dict[str, Path] = {}
    for definition in sync.node_service.definitions() or ():
        if definition.home is None:
            raise NodeUnclear(f"{definition.path} runs a DKG node of Blackbox's, and it can not be told where that node is. "
                              "Setup will not start a second one beside it. Nothing was changed. Run Blackbox's one-line "
                              "installer again, or remove that file if the node is gone, then run setup again.")
        if not _is_usable(definition.home):
            continue
        if not _is_ours(definition.home, definition.programs):
            raise NodeUnclear(f"{definition.path} runs a DKG node, and it can not be told whether Blackbox set it up: "
                              f"{definition.home}. Setup will not start a second one beside it. Nothing was changed. "
                              "Remove that service if it is not Blackbox's, then run setup again.")
        homes[os.path.realpath(definition.home)] = definition.home
    if len(homes) > 1:
        raise NodeUnclear(f"Two services run a DKG node of Blackbox's: {' and '.join(map(str, homes.values()))}. Nothing was "
                          "changed. Remove the service of the one you do not use, then run setup again.")
    for home in homes.values():
        return InstalledNode(root=home.parent, port=_own_port(home))
    return None


def _is_usable(home: Path) -> bool:
    """Whether *home* holds a node setup could keep. Not one being moved out of, nor the first releases' place
    (``<Blackbox home>/dkg``): the installer moves that one to the new place itself."""
    return _any_there(home, _STATE_FILES) and not _is_left_behind(home) and not _same(home, constants.blackbox_home() / "dkg")


def _any_there(folder: Path, names: tuple[str, ...]) -> bool:
    for name in names:
        try:
            (folder / name).stat()
            return True
        except (FileNotFoundError, NotADirectoryError):
            continue
        except OSError as exc:
            raise NodeUnclear(f"Blackbox's DKG node at {folder} could not be looked at: {exc.strerror}.") from exc
    return False


def _is_ours(home: Path, programs: Iterable[str]) -> bool:
    """Whether the installer set the node up: a folder it names, with its marker, or (a node from before the marker)
    one of the *programs* recorded for it beside the folder."""
    beside = home.parent / "dkg" / "node_modules" / ".bin"
    return home.name == NODE_FOLDER and (_any_there(home, (OUR_MARKER,)) or any(
        program and _same(Path(program).expanduser().parent, beside) for program in programs))


def _is_left_behind(home: Path) -> bool:
    """Whether *home* is in the checkout the installer is moving Blackbox out of. WHY: the move copies the node to
    :func:`default_root` first and, across disks, keeps the old folder, which the settings still name; that
    checkout is retired once setup is done."""
    try:
        moving = (constants.blackbox_home() / "moving-from").read_text(encoding="utf-8-sig").splitlines()
    except OSError:
        return False
    return bool(moving) and bool(moving[0]) and _same(home.parent, Path(moving[0]))


def _port(entry: Mapping[str, object]) -> Optional[int]:
    try:
        url = urlsplit(str(entry.get("dkg_url") or ""))
        return url.port if url.hostname in _LOOPBACK else None
    except ValueError:   # not a port number
        return None


def _own_port(home: Path) -> Optional[int]:
    """The port in the node's own config.json (``apiPort``), where the installer put it."""
    try:
        port = json.loads((home / "config.json").read_text(encoding="utf-8-sig")).get("apiPort")
    except (OSError, ValueError, AttributeError):
        return None
    return port if type(port) is int and 0 < port < 65536 else None


def _same(one: Path, other: Path) -> bool:
    return os.path.realpath(one) == os.path.realpath(other)
