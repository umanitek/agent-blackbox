"""Pairing a companion app's key the way the product now requires: held, confirmed by the person, paired.

The companion app is also held to the program the person confirmed (``approvals.companion``, DEC-317). A test
whose subject is not that pin pairs and answers as a system that pins nothing: :data:`UNPINNED`, or a store
built with :class:`NotPinned` when the dashboard's routes do the asking (a TestClient has no real program
behind its connection, so on macOS the real check would refuse every pairing).
"""

from __future__ import annotations

from typing import Optional

from plugins.blackbox.approvals.companion import Caller, CompanionPin
from plugins.blackbox.approvals.store import Approvals

#: A caller on a system that pins nothing: the key's proof alone decides. It names a program: one that could not be
#: told (an agent's, or one whose parents could not be read) is held no pairing at all.
UNPINNED = Caller("/opt/companion/companion", enforced=False)


class NotPinned(CompanionPin):
    """The companion strategy of a system that pins nothing (and never writes a pin)."""

    def caller(self, program: Optional[str], *_running) -> Caller:
        return UNPINNED

    def save(self, identity) -> None:
        raise AssertionError("a system that pins nothing never saves a pin")


def unpinned_store(**kwargs) -> Approvals:
    """A store whose routes check callers as a system that pins nothing."""
    return Approvals(companion=NotPinned(), **kwargs)


def pair_confirmed(store: Approvals, key: bytes) -> bool:
    """Pair *key* as a first key after the person's confirmation (the system password prompt or
    ``blackbox approve``, here ``approve_confirmed``). True when it is paired."""
    held = store.hold_pair(key.hex(), caller=UNPINNED)
    return held is not None and store.approve_confirmed(held.id) and store.pair(key.hex(), caller=UNPINNED)
