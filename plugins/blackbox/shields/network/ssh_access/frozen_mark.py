"""The frozen mark: a small file in Blackbox's own folder that exists exactly while this machine
is frozen (or a freeze was asked and not yet confirmed). The guard reads it on EVERY tool call
(:func:`frozen` — one ``lstat``, and a small read while the mark is there; microseconds, no network), so AI agents pause the moment a freeze
is asked, in every mode, without waiting for the helper.

Who writes it: :func:`..freeze` (put), and the helper's report (:mod:`.report_part`: put while the
helper holds a freeze, removed once it holds none and none is pending). Agents can not write
Blackbox's folder (the hooks' self-protection and the sandbox close it), so an agent can not
remove the mark to free itself.

A freeze that only WAITS for the helper has nobody to end it at its automatic release time, so its mark carries that
time (``until``) and stops counting then. The mark of a freeze the helper holds carries none: the helper ends it.

Like the person's Stop (``kernel.protection_stop``): a REGULAR file, never a link.

Usage::

    put(state)       # frozen (``waiting=True``: only asked, ends by itself at its release time)
    frozen()         # True while it is there
    holder()         # ("organisation", "Acme") — who froze it, for the refusal's sentence
    remove()
"""

from __future__ import annotations

import json
import os
import stat
import time
from pathlib import Path
from typing import Any, Optional

from ....kernel import constants
from ....kernel.bounded_files import atomic_write, read_small_text
from .model import FreezeState

MARK_NAME = "machine-frozen.json"
MAX_MARK_BYTES = 2048


def mark_path() -> Path:
    return constants.blackbox_home() / "network-shield" / MARK_NAME


def frozen() -> bool:
    """True while the mark is a regular file (a link or anything else does not count) and the time it may carry has not
    come. A mark that is there and can not be read counts: a pause ends only on a time that was read."""
    try:
        if not stat.S_ISREG(os.lstat(mark_path()).st_mode):
            return False
    except OSError:
        return False
    until = _body().get("until")
    return not (type(until) in (int, float) and 0 < until <= time.time())


def _body() -> dict[str, Any]:
    """What the mark records ({} when unreadable)."""
    text = read_small_text(str(mark_path()), MAX_MARK_BYTES, nofollow=True) or ""
    try:
        raw = json.loads(text)
    except ValueError:
        return {}
    return raw if isinstance(raw, dict) else {}


def holder() -> tuple[str, str]:
    """``(by, organisation)`` of the freeze the mark records (``("local", "")`` when unreadable)."""
    raw = _body()
    return str(raw.get("by") or "local"), str(raw.get("organisation") or "")[:80]


def put(state: FreezeState, *, waiting: bool = False) -> None:
    """Writes the mark for *state* (replacing one already there). *waiting*: the helper does not hold it yet, so the
    pause ends by itself at its automatic release time, when it has one."""
    body = {"freeze_id": state.freeze_id, "by": state.by, "organisation": state.organisation, "level": state.level,
            "until": state.auto_release_at if waiting else 0}
    atomic_write(mark_path(), json.dumps(body) + "\n", mode=0o600)


def remove() -> None:
    """Removes the mark (agents may act again)."""
    try:
        os.unlink(mark_path())
    except FileNotFoundError:
        pass


def remove_older() -> None:
    """Removes a mark an older version left (it does not say whether it ends). WHY no other: a helper report may put a
    new one at the same moment, and that freeze stands."""
    if frozen() and "until" not in _body():
        remove()


def sync_waiting(state: Optional[FreezeState]) -> None:
    """The mark as the freeze still waiting for the helper says (none is held): put, or removed when none waits."""
    if state is not None and state.frozen:
        put(state, waiting=True)
    else:
        remove()
