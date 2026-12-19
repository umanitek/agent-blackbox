"""The frozen mark: a small file in Blackbox's own folder that exists exactly while this machine
is frozen (or a freeze was asked and not yet confirmed). The guard reads it on EVERY tool call
(:func:`frozen` — one ``lstat``, microseconds, no network), so AI agents pause the moment a freeze
is asked, in every mode, without waiting for the helper.

Who writes it: :func:`..freeze` (put), and the helper's report (:mod:`.report_part`: put while the
helper holds a freeze, removed once it holds none and none is pending). Agents can not write
Blackbox's folder (the hooks' self-protection and the sandbox close it), so an agent can not
remove the mark to free itself.

Like the person's Stop (``kernel.protection_stop``): a REGULAR file, never a link.

Usage::

    put(state)       # frozen
    frozen()         # True while it is there
    holder()         # ("organisation", "Acme") — who froze it, for the refusal's sentence
    remove()
"""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path
from typing import Optional

from ....kernel import constants
from ....kernel.bounded_files import atomic_write, read_small_text
from .model import FreezeState

MARK_NAME = "machine-frozen.json"
MAX_MARK_BYTES = 2048


def mark_path() -> Path:
    return constants.blackbox_home() / "network-shield" / MARK_NAME


def frozen() -> bool:
    """True while the mark is a regular file (a link or anything else does not count)."""
    try:
        return stat.S_ISREG(os.lstat(mark_path()).st_mode)
    except OSError:
        return False


def holder() -> tuple[str, str]:
    """``(by, organisation)`` of the freeze the mark records (``("local", "")`` when unreadable)."""
    text = read_small_text(str(mark_path()), MAX_MARK_BYTES, nofollow=True) or ""
    try:
        raw = json.loads(text)
    except ValueError:
        return "local", ""
    if not isinstance(raw, dict):
        return "local", ""
    return str(raw.get("by") or "local"), str(raw.get("organisation") or "")[:80]


def put(state: FreezeState) -> None:
    """Writes the mark for *state* (replacing one already there)."""
    body = {"freeze_id": state.freeze_id, "by": state.by, "organisation": state.organisation, "level": state.level}
    atomic_write(mark_path(), json.dumps(body) + "\n", mode=0o600)


def remove() -> None:
    """Removes the mark (agents may act again)."""
    try:
        os.unlink(mark_path())
    except FileNotFoundError:
        pass


def sync(state: Optional[FreezeState]) -> None:
    """The mark as *state* says: put while frozen, removed otherwise."""
    if state is not None and state.frozen:
        put(state)
    else:
        remove()
