"""Each verified asset's content fingerprint: recorded at its first read, re-checked every refresh.

WHY (security finding 2026-12-12, live lookup trusts verified assets by graph name): the scope trusts a
verified asset by its graph NAME, and the facts read at first sight (:mod:`.asset_facts`) were never
compared with the store again. A program that writes the node's store could cut a verified rule out
(the package then reads clean) or write one into a BLOCK or undecided asset (served as a verified
block). A confirmed asset is anchored on chain and never changes, so any change to its triples in the
local store is tampering or damage, never news.

The fingerprint is ``"<triples>:<s0>:<s1>:<s2>:<s3>"``: how many triples the asset's graph holds,
and four sums over them, each of an independent 24-bit slice of the triple's MD5 (96 bits in all) —
order-free, so the store computes it in one aggregate. Deleting, adding or changing any triple changes
it. WHY four (LOOP-002 cycle 23): one 24-bit sum let a writer swap a triple for a filler with the same
slice, found in seconds. Replacing ONE triple now needs a 96-bit match. It is still a tamper ALARM,
not a proof: sums are additive, so a writer who swaps MANY triples at once can balance them faster
than 2^96 (a k-sum search). The proof would be the asset's Merkle root, which the local store does not
serve (recomputing it pulls every triple). The root fix is closing the store's port to everyone but
the node (DEC-140). The triple count is read FIRST, in a cheap query of its own: a cut or a padding
shows there without the heavy hash, and a padding that makes the hash time out is caught by the count.
A fingerprint in an older shape is forgotten and read afresh, never taken as a change.

A reading is believed only once a second, later reading agrees (``pending`` until then): the
node's listing can name an asset while its triples are still landing, and a half-arrived asset
taken as its content would be mistrusted for good. A store rebuild (``blackbox sync
--rebuild-store``) calls :func:`forget_fingerprints`, so the new copy is read afresh.

Cost (LES-184/186): one query (:data:`FINGERPRINT_QUERY`) per batch of at most :data:`BATCH_TRIPLES` saved triples,
bound to its graphs by VALUES, never a whole-store aggregate; a per-refresh :data:`BUDGET_SECONDS`, not-believed assets
first, then those checked longest ago, so a slow store spreads the round over refreshes. A batch that times out is split
and its halves asked at once, in the same round; an asset that times out alone backs off (:data:`BACKOFF_FIRST_SECONDS`
doubling to :data:`BACKOFF_MAX_SECONDS`) and is asked alone from then on, so one slow asset neither holds the others back
nor puts a 20 s query on the node every refresh. WHY by triples (BB-120, the 1.9.1 test VM): a cold read costs ~1.4 s per
10,000-triple asset, so 20-asset batches all timed out and the not-believed assets sat days back in the queue of assets
asked alone. The 20 s limit is never raised: a timed-out query keeps running in the store. An asset whose read timed out
on :data:`DISTRUST_AFTER_TIMEOUTS` refreshes running is NOT believed (changed :data:`UNREADABLE`): a check that cannot
read its input has not checked it (LES-PENDING-d0a9dd), and a writer could pad the graph until the aggregate times out.
Unreadable is a read that failed, never a change (BB-120): such an asset is read again after
:data:`UNREADABLE_RETRY_SECONDS`, the alarm says it could not be read, no catch-up is asked for it, and its first good
read ends it (judged then like any reading). A store that does not answer at all ends the round (no asset is judged on
it). Its cost on a real store copy, with the read-front hop, is a release gate (timed by the DKG node specialist).

Detection window (a security bound, LES-141): the check runs with the ruleset refresh, at most the
sync interval apart (``sync_interval``, at least 1 h), so a change is caught within one interval
while the 60 s budget covers every asset, later when a round spreads over refreshes or an asset
backs off. DEC-146 records why it rides the refresh rather than a faster schedule of its own.

An asset whose fingerprint no longer matches is CHANGED: its rows are never served, every lookup
answers could-not-tell while one is in scope (a cut rule leaves no row to notice), the lookup health
alarm says so, and the refresh asks the node for a fresh catch-up (at most once per
:data:`REFETCH_MIN_SECONDS`). When the store matches again the asset is trusted again.

Usage::

    facts, changed, refetch_at = after_refresh(client, graph_id, store, facts, scope_graphs,
                                               previous.changed_assets, previous.refetch_at)   # the refresh
    changed_assets(facts, scope_graphs)               # graphs not to believe
"""

from __future__ import annotations

import json
import logging
import time
from collections import deque
from dataclasses import replace
from typing import Iterable, Mapping, Optional

from ...kernel import constants, sparql_text
from ...kernel.bounded_files import atomic_write, read_small_text
from ...kernel.dkg_client import DkgClient, DkgError, extract_binding
from ...kernel.store import StoreClient
from . import health
from .asset_facts import AssetFacts

logger = logging.getLogger(__name__)

#: The fingerprint query's name, for timing on a real store.
FINGERPRINT_QUERY = "asset-content-fingerprint"
#: Saved triples per query (~7 s cold on the test VM), an asset of unknown size counted as a typical
#: one, the most assets one query names, seconds each query may take, the pause between queries and the
#: seconds one refresh spends here (the rest waits for the next refresh).
BATCH_TRIPLES = 50_000
UNKNOWN_TRIPLES = 10_000
BATCH = 20
QUERY_TIMEOUT_SECONDS = 20.0
PAUSE_SECONDS = 0.2
BUDGET_SECONDS = 60.0
#: The least time between two catch-ups asked because an asset changed: a writer who keeps
#: changing assets must not keep the node re-downloading.
REFETCH_MIN_SECONDS = 6 * 3600.0
#: The back-off for an asset whose fingerprint read timed out on its own: two refreshes at the
#: shortest sync interval, doubling to a day.
BACKOFF_FIRST_SECONDS = 2 * 3600.0
BACKOFF_MAX_SECONDS = 24 * 3600.0
#: Once an asset is not believed because its reads timed out, it is asked again after this, not
#: after the back-off: before the next regular refresh (at least hourly), yet not on every quick
#: catch-up refresh, where a slow asset must not be asked first each time (BB-120, DEC-PENDING-59bf3a).
UNREADABLE_RETRY_SECONDS = 15 * 60.0
#: The stamp a store rebuild leaves (in Blackbox's home): fingerprints read before it are forgotten.
RESET_STAMP = "verified-asset-fingerprints-reset.json"
#: Timed-out reads on refreshes running after which an asset is not believed.
DISTRUST_AFTER_TIMEOUTS = 2
#: The ``changed`` value of an asset whose fingerprint could not be read (not believed).
UNREADABLE = "unreadable"
#: The ``changed`` suffix of an asset whose triple count alone already differs.
_COUNT_DIFFERS = "count-differs"
#: Independent 24-bit slices of each triple's MD5 that are summed (96 bits in all).
_SLICES = 4
#: What the store gives for an asset graph that holds nothing (no row comes back for it).
EMPTY = "0" + ":0" * _SLICES
#: How many verified assets, chosen at random, are asked whether they are still in the store: before a lookup that
#: found nothing answers "clean" (``presence``) and by the store-health re-measure (``lookup``). How long an "all
#: there" is believed is ``presence.WITNESS_SECONDS``, not this.
WITNESSES = 8
#: The store client's reason for a query that ran past its timeout.
_TIMEOUT = "timeout"
#: Hex digits of each triple's MD5 summed (24 bits: a 100k-triple asset sums under 2^41).
_DIGITS = 6
_HEX = "0123456789abcdef"


def fingerprint_sparql(batch: list[str]) -> str:
    """:data:`FINGERPRINT_QUERY` for *batch*: ``?g ?n ?s0 … ?s3`` per asset graph. A graph name that
    cannot be written as ``<iri>`` is left out (it then reads as not answered)."""
    sums = " ".join(f"(SUM(COALESCE({_slice(index * _DIGITS)}, 0)) AS ?s{index})" for index in range(_SLICES))
    return (f"SELECT ?g (COUNT(*) AS ?n) {sums} WHERE {{ VALUES ?g {{ {_values(batch)} }} "
            f"GRAPH ?g {{ ?t ?p ?o . }} "
            f'BIND(MD5(CONCAT(STR(?t), " ", STR(?p), " ", STR(?o))) AS ?h) }} GROUP BY ?g')


def count_sparql(batch: list[str]) -> str:
    """The cheap first read for *batch*: ``?g ?n`` (its triples) per asset graph."""
    return f"SELECT ?g (COUNT(*) AS ?n) WHERE {{ VALUES ?g {{ {_values(batch)} }} GRAPH ?g {{ ?t ?p ?o . }} }} GROUP BY ?g"


def present_sparql(batch: list[str]) -> str:
    """Which assets in *batch* hold anything at all (``?g``). EXISTS stops at an asset's first
    triple, so the cost is the number of assets asked, never their size."""
    return f"SELECT ?g WHERE {{ VALUES ?g {{ {_values(batch)} }} FILTER EXISTS {{ GRAPH ?g {{ ?t ?p ?o . }} }} }}"


def _values(batch: list[str]) -> str:
    return " ".join(filter(None, map(sparql_text.sparql_iri, batch)))


def _slice(offset: int) -> str:
    """The 24-bit number in hex digits *offset* … *offset* + 5 of ``?h``, as a SPARQL expression."""
    return " + ".join(f'STRLEN(STRBEFORE("{_HEX}", SUBSTR(?h, {offset + index + 1}, 1))) * {16 ** (_DIGITS - 1 - index)}'
                      for index in range(_DIGITS))


def after_refresh(client: DkgClient, context_graph_id: str, store: Optional[StoreClient],
                  facts: Mapping[str, AssetFacts], graphs: frozenset[str], changed_before: frozenset[str],
                  refetch_at: float) -> tuple[dict[str, AssetFacts], frozenset[str], float]:
    """The refresh's step: (*facts* with fingerprints compared, the changed assets, the scope's next
    ``refetch_at``). While an asset is changed the lookup alarm is raised and, when one newly
    changed, the node is asked for a fresh catch-up (rate-limited); when every asset matches again
    the alarm ends at once, not at the lookup breaker's next probe."""
    checked = recheck(store, facts, graphs)
    changed = changed_assets(checked, graphs)
    if not changed:
        if changed_before:
            health.HEALTH.record(True)
        return checked, changed, refetch_at
    health.HEALTH.record(False, changed_reason(changed, checked), store_answers=True)   # the store answered (BB-095)
    now = time.time()
    # A read that was too slow is not news a re-download could fix (BB-120): only real changes ask.
    real, real_before = _really_changed(changed, checked), _really_changed(changed_before, facts)
    if not refetch_due(real, real_before, refetch_at, now):
        return checked, changed, refetch_at
    try:
        client.subscribe_context_graph(context_graph_id)   # a subscribe starts the node's catch-up job
        logger.warning("blackbox: asked the node to catch %s up again (%d changed asset(s))", context_graph_id, len(changed))
    except DkgError as exc:
        logger.warning("blackbox: could not ask the node to catch %s up again: %s", context_graph_id, exc)
    return checked, changed, now


def recheck(store: Optional[StoreClient], facts: Mapping[str, AssetFacts], graphs: Iterable[str], *,
            now: Optional[float] = None, budget_seconds: float = BUDGET_SECONDS) -> dict[str, AssetFacts]:
    """*facts* with the in-scope assets' fingerprints read: a first reading pending, believed on a
    second equal one, compared once believed (``changed`` set to what the store holds now, or
    cleared when it matches again). Assets checked longest ago go first, those that timed out
    before one at a time and only once their back-off is over (module doc)."""
    reset = reset_at()
    checked = {graph: _loaded(fact, reset) for graph, fact in facts.items()}
    if store is None:
        return checked
    now = time.time() if now is None else now
    deadline = time.monotonic() + budget_seconds
    queue, asked = deque(_batches(checked, graphs, now)), 0
    while queue:
        if time.monotonic() >= deadline:
            logger.info("blackbox: verified asset fingerprints — the rest wait for the next refresh")
            break
        batch = queue.popleft()
        if asked:
            time.sleep(PAUSE_SECONDS)   # between queries, so the node's own queries run in the gaps
        asked += 1
        read, reason = _read(store, batch, checked)
        if read is None and reason != _TIMEOUT:
            break                       # the store is not answering at all: nothing to learn this round
        if read is None and len(batch) > 1:
            queue.extendleft([batch[len(batch) // 2:], batch[:len(batch) // 2]])   # the halves, next (BB-120)
            continue
        for graph in batch:
            checked[graph] = _judged(graph, checked[graph], read.get(graph, EMPTY), now) if read is not None \
                else _backed_off(graph, checked[graph], now=now)
    return checked


def _loaded(fact: AssetFacts, reset: float) -> AssetFacts:
    """*fact* as this round starts: forgotten after a store rebuild or in an older shape; a timeout mark
    a batch left before batches were split (no retry time: never slow on its own) dropped (BB-120)."""
    if fact.checked_at <= reset or _older_shape(fact):
        return _forgotten(fact)
    return replace(fact, check_failures=0) if fact.check_failures and not fact.retry_at else fact


def _older_shape(fact: AssetFacts) -> bool:
    """A fingerprint saved in an earlier shape (``"<n>:<one sum>"``): read afresh, never a change."""
    return any(value and value.count(":") != _SLICES for value in (fact.fingerprint, fact.pending))


def _batches(facts: Mapping[str, AssetFacts], graphs: Iterable[str], now: float) -> list[list[str]]:
    """This round's queries in order: the not-believed assets first (they hold the lookups off, BB-120),
    then those checked longest ago, packed up to :data:`BATCH_TRIPLES` saved triples and :data:`BATCH`
    assets (:func:`_triples`); assets still backing off are left out."""
    due = sorted((graph for graph in graphs if graph in facts and facts[graph].retry_at <= now),
                 key=lambda graph: (not facts[graph].changed, facts[graph].checked_at, graph))
    batches: list[list[str]] = []
    weight = 0
    for graph in due:
        size = _triples(facts[graph])
        if not batches or weight + size > BATCH_TRIPLES or len(batches[-1]) >= BATCH:
            batches.append([])
            weight = 0
        batches[-1].append(graph)
        weight += size
    return batches


def _triples(fact: AssetFacts) -> int:
    """What *fact* weighs in a batch: its saved triple count (:data:`UNKNOWN_TRIPLES` before its first
    read); a whole batch once it timed out on its own (it has a retry time), so it is asked alone."""
    saved = (fact.fingerprint or fact.pending).split(":", 1)[0]
    return BATCH_TRIPLES if fact.retry_at else int(saved) if saved.isdigit() and int(saved) else UNKNOWN_TRIPLES


def _backed_off(graph: str, fact: AssetFacts, *, now: float) -> AssetFacts:
    """*fact* after its fingerprint read timed out with the asset asked alone: not asked again before its
    back-off is over, and alone. On the :data:`DISTRUST_AFTER_TIMEOUTS`-th refresh running it is not
    believed (:data:`UNREADABLE`) until a read succeeds."""
    failures = fact.check_failures + 1
    wait = min(BACKOFF_MAX_SECONDS, BACKOFF_FIRST_SECONDS * 2 ** (failures - 2)) if failures > 1 else BACKOFF_FIRST_SECONDS
    # checked_at moves too: an asset never read once stays at 0, which a store reset's comparison
    # (checked_at <= reset_at) would take as "read before the reset" and wipe its timeouts every round.
    fact = replace(fact, check_failures=failures, retry_at=now + wait, checked_at=now)
    if failures < DISTRUST_AFTER_TIMEOUTS:
        return fact
    if not fact.changed:
        logger.error("blackbox: SECURITY verified asset %s could not be fingerprinted on %d refreshes running; "
                     "its rules are not believed until a read succeeds", graph, failures)
    # WHY a short fixed wait, not the back-off (BB-120): a back-off doubling to a day kept an asset
    # that is not believed out of the checks for most of a day. One query per regular refresh, alone
    # and inside the refresh's budget, is the bounded cost of ending it soon.
    return replace(fact, changed=fact.changed or UNREADABLE, retry_at=now + UNREADABLE_RETRY_SECONDS)


def _forgotten(fact: AssetFacts) -> AssetFacts:
    """*fact* with its fingerprint readings dropped (a store rebuild came after them)."""
    if not (fact.fingerprint or fact.pending or fact.changed or fact.check_failures):
        return fact
    return replace(fact, fingerprint="", pending="", changed="", check_failures=0, retry_at=0.0)


def forget_fingerprints(now: Optional[float] = None) -> None:
    """Forget every saved fingerprint (the store was rebuilt: its copy is new). Takes effect at the
    next refresh, which reads every asset afresh."""
    atomic_write(constants.blackbox_home() / RESET_STAMP, json.dumps({"at": time.time() if now is None else now}))


def reset_at() -> float:
    """Epoch seconds of the last :func:`forget_fingerprints` (0.0 = never)."""
    text = read_small_text(str(constants.blackbox_home() / RESET_STAMP), 4096, nofollow=True)
    try:
        return float((json.loads(text or "{}") or {}).get("at") or 0.0)
    except (ValueError, TypeError, AttributeError):
        return 0.0


def changed_assets(facts: Mapping[str, AssetFacts], graphs: Iterable[str]) -> frozenset[str]:
    """The assets among *graphs* whose content no longer matches their fingerprint."""
    return frozenset(graph for graph in graphs if (fact := facts.get(graph)) is not None and fact.changed)


def changed_reason(changed: frozenset[str], facts: Optional[Mapping[str, AssetFacts]] = None) -> str:
    """The lookup's could-not-tell reason (and the health alarm's text) while *changed* is not empty;
    with *facts*, the assets that could not be read are named apart from those that changed (BB-120)."""
    real = _really_changed(changed, facts or {})
    parts = [f"{len(real)} verified asset(s) changed in the local store since they were first read "
             f"(not believed until the node's copy matches again; the node was asked to catch up)"] if real else []
    if changed - real:
        parts.append(f"{len(changed - real)} verified asset(s) could not be read in time to check their content "
                     f"(the store answered too slowly): not believed until a read succeeds; Blackbox reads them "
                     f"again at the next refresh")
    return "; ".join(parts)


def content_changed(facts: Mapping[str, AssetFacts], graphs: Iterable[str]) -> frozenset[str]:
    """The assets among *graphs* whose content no longer matches their fingerprint, leaving out those
    that only could not be read: what a fresh download could fix (BB-120)."""
    return _really_changed(changed_assets(facts, graphs), facts)


def _really_changed(graphs: frozenset[str], facts: Mapping[str, AssetFacts]) -> frozenset[str]:
    """*graphs* less those whose ``changed`` is :data:`UNREADABLE` in *facts* (a read that failed)."""
    return frozenset(graph for graph in graphs if (fact := facts.get(graph)) is None or fact.changed != UNREADABLE)


def refetch_due(changed_now: frozenset[str], changed_before: frozenset[str], last_refetch_at: float,
                now: float) -> bool:
    """True when the refresh should ask the node for a catch-up: an asset changed that was not
    changed before, and the last such request is :data:`REFETCH_MIN_SECONDS` old."""
    return bool(changed_now - changed_before) and now - last_refetch_at >= REFETCH_MIN_SECONDS


def _judged(graph: str, fact: AssetFacts, fingerprint: str, now: float) -> AssetFacts:
    fact = replace(fact, check_failures=0, retry_at=0.0)
    if fact.changed == UNREADABLE:   # it read: judged as any reading from here (BB-120)
        logger.warning("blackbox: verified asset %s could be read again", graph)
        fact = replace(fact, changed="")
    if not fact.fingerprint:
        # Not believed yet: an asset that holds nothing is not even pending, and a reading is
        # believed only when the next one agrees (a half-arrived asset reads differently each time).
        if fingerprint == EMPTY:
            return fact
        if fingerprint == fact.pending:
            return replace(fact, fingerprint=fingerprint, pending="", checked_at=now, changed="")
        return replace(fact, pending=fingerprint, checked_at=now)
    if fingerprint == fact.fingerprint:
        if fact.changed:
            logger.warning("blackbox: verified asset %s matches its fingerprint again; trusted again", graph)
        return replace(fact, checked_at=now, changed="")
    if fingerprint != fact.changed:
        logger.error("blackbox: SECURITY verified asset %s changed in the local store (recorded %s, now %s); "
                     "its rules are not believed", graph, fact.fingerprint, fingerprint)
    return replace(fact, checked_at=now, changed=fingerprint)


def _read(store: StoreClient, batch: list[str], facts: Mapping[str, AssetFacts]) -> tuple[Optional[dict[str, str]], str]:
    """(asset graph → its fingerprint for *batch* — a graph the store holds nothing for is absent:
    :data:`EMPTY` —, "") or (None, why the store did not answer). The triple count is read first
    (:func:`count_sparql`): a believed asset whose count differs is answered ``"<n>:count-differs"``
    without the heavy hash, which is asked only for the rest."""
    counts, reason = _select(store, count_sparql(batch), batch, lambda row: str(_int(row.get("n"))))
    if counts is None:
        return None, reason
    read = {graph: f"{counts.get(graph, '0')}:{_COUNT_DIFFERS}" for graph in batch
            if facts[graph].fingerprint and counts.get(graph, "0") != facts[graph].fingerprint.split(":", 1)[0]}
    rest = [graph for graph in batch if graph not in read]
    if not rest:
        return read, ""
    hashed, reason = _select(store, fingerprint_sparql(rest), rest,
                             lambda row: ":".join(str(_int(row.get(name))) for name in ("n", *(f"s{i}" for i in range(_SLICES)))))
    return (None, reason) if hashed is None else ({**read, **hashed}, "")


def _select(store: StoreClient, sparql: str, batch: list[str], value) -> tuple[Optional[dict[str, str]], str]:
    answer = store.select(sparql, timeout=QUERY_TIMEOUT_SECONDS)
    if not answer.known:
        logger.warning("blackbox: verified asset fingerprints not read for %d asset(s) (%s)", len(batch), answer.reason)
        return None, answer.reason
    wanted = set(batch)
    return {graph: value(row) for row in answer.rows or [] if (graph := extract_binding(row.get("g"))) in wanted}, ""


def _int(cell: object) -> int:
    try:
        return int(float(extract_binding(cell) or 0))
    except ValueError:
        return 0
