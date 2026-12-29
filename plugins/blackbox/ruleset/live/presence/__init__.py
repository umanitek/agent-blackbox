"""Whether the verified assets this machine believes are still in the store: a few asked at random each time
(:func:`missing_from_store`), and the words for those that are gone (:func:`gone_from`, :func:`gone_reason`). The
lookup asks it before it calls a miss "clean", and the pulse's re-measure reads its answer (``.lookup.remeasure``).
Moved out of ``asset_integrity`` by the size alarm; ``asset_integrity`` keeps the presence query it sends
(:func:`.asset_integrity.present_sparql`) and how many it asks (:data:`.asset_integrity.WITNESSES`).

Usage::

    why, answered = missing_from_store(store, scope.asset_facts, scope.assertion_graphs)   # ("", True): all there
"""

from __future__ import annotations

import random
import time
from typing import Any, Collection, Iterable, Mapping, Optional, Sequence

from ....kernel.dkg_client import extract_binding
from ....kernel.store import StoreClient
from ..asset_facts import AssetFacts
from ..asset_integrity import WITNESSES, present_sparql

#: How long a process believes the verified assets asked for were all there.
WITNESS_SECONDS = 5.0
_all_there: dict[tuple[str, frozenset[str]], float] = {}


def missing_from_store(store: StoreClient, facts: Mapping[str, AssetFacts], graphs: Iterable[str]) -> tuple[str, bool]:
    """``(why, the store answered)``: why what a lookup did not find is not "clean" — some of the
    assets this machine has verified are gone from the store, or the store did not answer the check.
    ``("", True)`` when the ones asked are all there, or none is verified yet.

    WHY: a wiped or emptied store answers every lookup with no rows, which read as clean until the
    next refresh compared it. Asks :data:`WITNESSES` verified assets, chosen at random each time, so
    a store that lost half of them is seen 255 times in 256. It is a check for a wiped store, not for
    a careful cut: a few whole assets gone (one of 565: noticed 1 time in 70), or one rule cut from
    an asset that is still there, are the refresh's to find (:func:`recheck`). A yes holds
    :data:`WITNESS_SECONDS`."""
    if not facts:
        return "", True
    key = (store.url, frozenset(graphs))
    if time.monotonic() - _all_there.get(key, float("-inf")) < WITNESS_SECONDS:
        return "", True
    verified = [graph for graph in key[1] if (fact := facts.get(graph)) is not None and fact.fingerprint]
    asked = random.sample(verified, min(WITNESSES, len(verified)))
    if not asked:
        return "", True
    answer = store.select(present_sparql(asked))
    if not answer.known:
        return answer.reason, False
    gone = gone_from(asked, answer.rows)
    if gone:
        return gone_reason(gone, asked), True
    _all_there.clear()   # one entry: this process reads one store, and an old scope's answer is of no use
    _all_there[key] = time.monotonic()
    return "", True


def gone_from(asked: Sequence[str], rows: Optional[Sequence[Mapping[str, Any]]]) -> set[str]:
    """The assets of *asked* that the presence read (:func:`present_sparql`) did not return: a row naming any other
    graph proves nothing about the ones asked."""
    return set(asked) - {extract_binding(row.get("g")) for row in rows or []}


def gone_reason(gone: Collection[str], asked: Collection[str]) -> str:
    """What every surface says about verified assets *gone* from the store that answered for *asked*."""
    return f"{len(gone)} of {len(asked)} verified assets asked for are gone from the local store"


__all__ = ["WITNESS_SECONDS", "gone_from", "gone_reason", "missing_from_store"]
