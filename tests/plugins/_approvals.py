"""Pairing a companion app's key the way the product now requires: held, confirmed by the person, paired."""

from __future__ import annotations

from plugins.blackbox.approvals.store import Approvals


def pair_confirmed(store: Approvals, key: bytes) -> bool:
    """Pair *key* as a first key after the person's confirmation (the system password prompt or
    ``blackbox approve``, here ``approve_confirmed``). True when it is paired."""
    held = store.hold_pair(key.hex())
    return held is not None and store.approve_confirmed(held.id) and store.pair(key.hex())
