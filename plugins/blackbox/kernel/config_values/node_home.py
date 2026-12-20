"""Which folders the node's state may be in, as the protection lists keep them (``config.node_homes``).

Both the recorded home and the default are kept: a list that read only the default left the
installed node's API token readable and its store writable (LOOP-002 cycle 13, FIX-0826).

A recorded ``dkg_home`` is trusted only when it is safe to guard: an install that recorded ``~``,
``/`` or a relative value would otherwise make the hooks and the agent sandbox guard the person's
whole home or the whole disk (review of FIX-0826, 2026-12-12). Such a value is logged as an ERROR
once, and the default node home plus the install root's ``.dkg`` stand in for it (LES-PENDING-6e2af4:
a value a protection depends on is validated, its absence logged).
"""

from __future__ import annotations

import logging
import os
import sys

from .. import constants
from . import install_roots

# WHY config's logger name: the ERROR is about the person's config.yaml value, and health and the
# operators read config problems under that logger; this module is only where the check lives.
logger = logging.getLogger("plugins.blackbox.kernel.config")
#: The refused values already logged in this process (an ERROR once each, not per tool call).
_noted: set[str] = set()


def node_homes(configured: str) -> tuple[str, ...]:
    """The node homes to guard, given the *configured* (recorded) one: it and the default when it is
    safe (:func:`is_safe`), else the default and the install root's ``.dkg``; once each."""
    if is_safe(configured):
        homes: tuple[str, ...] = (os.path.normpath(os.path.expanduser(configured)), str(constants.blackbox_dkg_home()))
    else:
        if configured not in _noted:
            _noted.add(configured)
            logger.error("blackbox: dkg_home %r is not a folder Blackbox may keep as its node's own (it must be absolute "
                         "and not /, the home folder, the Hermes home or a folder above them); using %s and the "
                         "install root's .dkg instead", configured, constants.blackbox_dkg_home())
        homes = (str(constants.blackbox_dkg_home()), *install_root_homes())
    return tuple(dict.fromkeys(homes))


def is_safe(value: str) -> bool:
    """True when *value* may be guarded as the node's home: absolute after ``~`` is expanded, and not
    ``/``, the person's home, the Hermes home (or root) or any folder above one of them.

    Compared as real paths (a link to the home is the home) and, on macOS, case-folded: its file
    system ignores case, so ``/users/<me>`` is the home too (review of b5b01cb620)."""
    path = os.path.expanduser(value.strip())
    if not path or not os.path.isabs(path):
        return False
    path = _canonical(path)
    for kept in {os.path.expanduser("~"), str(constants.hermes_home()), str(constants.hermes_root())}:
        kept = _canonical(kept)
        if path == kept or kept.startswith(path.rstrip(os.sep) + os.sep):
            return False
    return path != os.sep


def _canonical(path: str) -> str:
    real = os.path.realpath(path)
    return real.casefold() if sys.platform == "darwin" else real


def install_root_homes() -> tuple[str, ...]:
    """``<install root>/.dkg`` for each install root (:func:`.install_roots.source_roots`, the one rule)."""
    return tuple(str(root / ".dkg") for root in install_roots.source_roots())
