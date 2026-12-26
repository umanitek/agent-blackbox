"""The Hermes homes the person detached: Hermes loads Blackbox there for its ``blackbox`` command only, with no hook.

WHY (BB-244): the command is the plugin's own, so taking the plugin out of Hermes' ``plugins.enabled`` took ``attach``,
``status`` and ``uninstall`` away with it. The plugin stays enabled, and this record says its hooks stay out.

One file for every home, ``$BLACKBOX_HOME/detached-homes.json`` (``{"homes": [folder, …]}``): in the folder agents can not
write, as the Stop's mark is. What can not be read holds no home, so protection stays ON. Read once per Hermes start,
by the plugin's ``register()``: standard library and the kernel only.

Usage::

    command_only.keep(home)      # a detach
    command_only.holds(home)     # True: no hook there
    command_only.forget(home)    # an attach, an uninstall
"""

from __future__ import annotations

import json
import os
from pathlib import Path

from .. import constants
from ..bounded_files import atomic_write, read_small_text

RECORD_NAME = "detached-homes.json"
MAX_RECORD_BYTES = 256 * 1024


def record_path() -> Path:
    """Where the record is, in Blackbox's own home."""
    return constants.blackbox_home() / RECORD_NAME


def _folder(home: Path) -> str:
    """One spelling for each folder: links and ``~`` resolved."""
    return os.path.realpath(os.path.expanduser(str(home)))


def _homes() -> set[str]:
    text = read_small_text(str(record_path()), MAX_RECORD_BYTES, nofollow=True) or ""
    try:
        homes = json.loads(text).get("homes")
    except (ValueError, AttributeError):
        return set()
    return {home for home in homes if isinstance(home, str)} if isinstance(homes, list) else set()


def _write(homes: set[str]) -> None:
    path = record_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    atomic_write(path, json.dumps({"homes": sorted(homes)}) + "\n", mode=0o600)


def holds(home: Path) -> bool:
    """Whether the person detached the Hermes in *home*."""
    return _folder(home) in _homes()


def keep(home: Path) -> None:
    """Record that *home* was detached. Raises OSError when it can not be saved: the detach then did not happen."""
    _write(_homes() | {_folder(home)})


def forget(home: Path) -> None:
    """*home* is protected again, or Blackbox left it. Raises OSError when it can not be saved."""
    homes = _homes()
    if _folder(home) in homes:
        _write(homes - {_folder(home)})
