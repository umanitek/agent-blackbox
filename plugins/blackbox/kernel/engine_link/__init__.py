"""The stable link an engine is run through, and paths written through it rather than past it.

A caller that ships this engine and may replace it (an add-on or a companion app that bundles
it) runs it through a link that stays put while what it points at moves: ``<data>/engine`` →
the current copy. The interpreter's own launcher resolves that link, so ``sys.executable``,
``sys.prefix`` and this plugin's folder all name the CURRENT copy. Every path Blackbox writes
for later (the services, the hook launcher, the runner's local-judgement file, the sandbox
shims) would then point at a copy that an update deletes, and hooks naming a missing Python
pass every call (fail-open) until the next setup. LES-179: keep a stable path as given.

The caller names the link in :data:`ENV` when it runs ``blackbox setup``; setup records it under
Blackbox's home (:func:`remember`), so every later process — services and the hook watch, which
start without that variable — maps paths the same way. :func:`stable` maps a path inside the
link's target back under the link; any other path is returned unchanged, so without a link
nothing changes.

Usage::

    engine_link.remember()                  # in `blackbox setup`: record BLACKBOX_ENGINE_LINK if given
    engine_link.stable(sys.executable)      # "<data>/engine/tools/…/python3", not the copy's own path
"""

from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Optional

from .. import constants
from ..bounded_files import atomic_write, read_small_text

#: The environment variable a caller names the engine's stable link in (an absolute path).
ENV = "BLACKBOX_ENGINE_LINK"
#: The file under Blackbox's home the link is recorded in (one line: the path).
RECORD = "engine-link"
_MAX_RECORD_BYTES = 4096


def _record() -> Path:
    return constants.blackbox_home() / RECORD


def link() -> Optional[str]:
    """The stable link: :data:`ENV` when set, else the recorded one; None when there is none,
    or when it is not an absolute path that exists."""
    raw = (os.environ.get(ENV) or read_small_text(str(_record()), _MAX_RECORD_BYTES) or "").strip()
    return raw if raw and os.path.isabs(raw) and os.path.exists(raw) else None


def remember() -> Optional[str]:
    """Record :data:`ENV` under Blackbox's home when it names a usable link; returns the link
    in force afterwards. Without the variable the recorded link (if any) is kept."""
    given = (os.environ.get(ENV) or "").strip()
    if given and os.path.isabs(given) and os.path.exists(given):
        atomic_write(_record(), given + "\n")
    return link()


def stable(path: str) -> str:
    """*path* written through the stable link when it lies inside the link's target, else as is."""
    root = link()
    if not root or not path:
        return path
    target = os.path.realpath(root)
    real = os.path.realpath(path) if os.path.isabs(path) else path
    for candidate in (path, real):
        if candidate == target:
            return root
        if candidate.startswith(target.rstrip(os.sep) + os.sep):
            return root.rstrip(os.sep) + os.sep + candidate[len(target.rstrip(os.sep)) + 1:]
    return path


def is_engine_runtime() -> bool:
    """Whether the Hermes this runs in is only the engine's runtime, not an agent the person uses:
    a caller that ships the engine runs it through a stable link (:func:`link`), or the
    interpreter lives inside an app bundle. The installer's ``hermes_is_engine_runtime`` is the
    same rule. Lists of the person's agents leave such a Hermes out (FIX-0580)."""
    return link() is not None or ".app/Contents/" in sys.prefix


__all__ = ["ENV", "RECORD", "is_engine_runtime", "link", "remember", "stable"]
