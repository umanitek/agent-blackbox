"""The verified graph's malicious domains and IP addresses, in full — what Network Shield enforces.

The live lookup answers one indicator at a time (fast enough for a tool call, far too slow in front
of every DNS lookup). Network Shield's enforcer needs the whole list in memory, so this reads every
verified network indicator with **exactly the live lookup's scope** (:class:`.scope.VerifiedScope`):

* only the scope's ``assertion_graphs`` — the confirmed, owner-pinned Verifiable Memory assets
  (a tentative, foreign or community asset never reaches the list);
* minus the subjects curator corrections suppress (``suppressed_subjects``);
* minus the identifiers the curator revoked (``revoked_identifiers``).

Both kinds of verified indicator count, as in the compile (``row_adapters._row_identity``): a
``defender:IocSignal`` (``dp:iocType`` + ``dp:value``) and an *active* ``blackbox:SourceObservation``
(``bp:canonicalType`` + ``bp:normalizedValue``) — of type ``domain`` or ``ip``. Values carry the
guard's own spelling (:func:`~...kernel.threat_ids.normalize_ioc_value`).

**How it reads** (the pattern of :mod:`.asset_facts`): a verified asset never changes once
confirmed, so each asset's indicators are read ONCE — one plain query per asset, bound to its own
graph (``GRAPH <asset>``; measured 0.06 s for 1,000 rows on a test VM (2026-11-20), where a batched
``VALUES ?g`` join with a type FILTER timed out) — and kept; assets the scope's facts count no
indicators in are skipped; a later scope reads only its new assets. One build runs at a time, in the background
(:func:`network_indicators` with ``wait=False`` never blocks a page); reads stop at the
:data:`BUDGET_SECONDS` budget or the first query the store cannot answer, and the rest are read
next time. A partial list is served with ``complete=False`` — never presented as the whole graph.

Usage::

    from plugins.blackbox import ruleset
    found = ruleset.network_indicators()            # waits for a build (a background reader)
    found = ruleset.network_indicators(wait=False)  # what is known now, or None (a page)
    found.domains, found.ips, found.complete
"""

from __future__ import annotations

import hashlib
import logging
import threading
import time
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Callable, Iterable, Optional

from ...kernel import threat_ids
from ...kernel.dkg_client import extract_binding
from ...kernel.store import StoreClient, current_store_url
from .scope import VerifiedScope

logger = logging.getLogger(__name__)

#: The indicator types Network Shield enforces at the network layer (an endpoint: an exact address
#: AND port, never the bare address).
NETWORK_TYPES = ("domain", "ip", "endpoint")
#: The most time one build spends reading; the rest waits for the next build.
BUDGET_SECONDS = 240.0
QUERY_TIMEOUT_SECONDS = 30.0
#: How long :func:`network_indicators` with ``wait=True`` waits for a running build.
WAIT_SECONDS = BUDGET_SECONDS + 10.0


@dataclass(frozen=True)
class NetworkIndicators:
    """Every verified malicious domain and IP address read so far, normalised.

    *assets* is how many confirmed assets were in scope and *read* how many are in the lists;
    *complete* is True when every one of at least one was read (an empty scope is never complete,
    KI-686); *built_at* is unix seconds.
    """

    domains: frozenset[str]
    ips: frozenset[str]
    assets: int
    read: int
    complete: bool
    built_at: float
    endpoints: frozenset[str] = frozenset()


@dataclass(frozen=True)
class Rows:
    """One asset's indicators, kept compact for as long as the dashboard runs (KI-675): row *i* is
    ``values[i]`` (its normalised value — the very string the lists hold, never a copy), of type
    ``kinds[i]`` (:data:`DOMAIN_KIND` / :data:`IP_KIND`, one byte), and its subject is known only
    by an 8-byte digest at ``subjects[8*i : 8*i+8]`` (:func:`subject_digest`) — the subject is
    needed only to apply a curator correction, which names it.

    WHY: kept as ``(subject, type, value)`` tuples, the cache of a complete graph (1.19 M rows,
    Linux round L2) held about 240 MB; this form holds about 20 MB. A digest collision could only
    make one more row look corrected — with 2^64 digests and a few thousand corrections, never in
    practice.
    """

    values: tuple[str, ...] = ()
    kinds: bytes = b""
    subjects: bytes = b""
    #: Per row: its source (one byte, an index into :data:`SOURCES`; 0 = a July row, never
    #: superseded), its fetch time (unix seconds, 0 unknown) and whether it is a withdrawal.
    sources: bytes = b""
    fetched: tuple[int, ...] = ()
    withdrawn: bytes = b""

    def __len__(self) -> int:
        return len(self.values)

    def __iter__(self):
        for index, value in enumerate(self.values):
            yield self.subjects[8 * index:8 * index + 8], KIND_NAMES[self.kinds[index]], value

    def records(self):
        """``(subject digest, type, value, source, fetched, withdrawn)`` for every row."""
        for index, (digest, kind, value) in enumerate(self):
            yield (digest, kind, value, self.sources[index] if self.sources else 0,
                   self.fetched[index] if self.fetched else 0, bool(self.withdrawn[index]) if self.withdrawn else False)


#: The one-byte kinds of :class:`Rows` and the type name each stands for.
DOMAIN_KIND, IP_KIND, ENDPOINT_KIND = 0, 1, 2
KIND_NAMES = ("domain", "ip", "endpoint")
#: The bb sources seen, interned: a row keeps the one-byte index (index 0 is "" — a July row).
SOURCES: list[str] = [""]
EMPTY_ROWS = Rows()


def subject_digest(subject: str) -> bytes:
    """The 8 bytes :class:`Rows` knows a subject by."""
    return hashlib.blake2b(subject.encode("utf-8"), digest_size=8).digest()

_lock = threading.Lock()
_built = threading.Event()
_state: dict[str, Any] = {"assets": {}, "key": None, "value": None, "building": False}


def _query(graph: str) -> str:
    """Both kinds of verified indicator in one asset (types are filtered after reading). A bb row
    comes with its source, lifecycle and fetch time — cut out of its provenance BY THE STORE, so the
    provenance text itself never travels (a source's withdrawal is a newer record, read alike)."""
    fetched = 'REPLACE(SUBSTR(STRAFTER(?prov, "\\"fetchedAt\\":"), 1, 40), "^ ?\\"([^\\"]*)\\".*$", "$1")'
    return (f"SELECT ?t ?type ?value ?src ?status ?fetched WHERE {{ {{ GRAPH <{graph}> {{ ?t a <urn:defender:IocSignal> ; "
            f"<urn:defender:p:iocType> ?type ; <urn:defender:p:value> ?value }} }} UNION {{ GRAPH <{graph}> {{ "
            f"?t a <urn:blackbox:SourceObservation> ; <urn:blackbox:p:lifecycleStatus> ?status ; "
            f"<urn:blackbox:p:canonicalType> ?type ; <urn:blackbox:p:normalizedValue> ?value . "
            f"OPTIONAL {{ ?t <urn:blackbox:p:sourceId> ?src }} OPTIONAL {{ ?t <urn:blackbox:p:provenanceJson> ?prov }} "
            f"BIND({fetched} AS ?fetched) }} }} }}")


def _source_index(source: str) -> int:
    if source not in SOURCES:
        if len(SOURCES) >= 256:
            return 0   # more sources than one byte names: read as July rows (never superseded)
        SOURCES.append(source)
    return SOURCES.index(source)


def _epoch(text: str) -> int:
    try:
        return int(datetime.fromisoformat(text.strip()).timestamp()) if text.strip() else 0
    except ValueError:
        return 0


def _read_asset(store: Any, graph: str) -> Optional[Rows]:
    """One asset's domain and IP indicators; None when the store could not answer."""
    answer = store.select(_query(graph), timeout=QUERY_TIMEOUT_SECONDS)
    if not answer.known:
        logger.info("blackbox: verified network indicators not read (%s); the rest wait", answer.reason)
        return None
    values: list[str] = []
    kinds, subjects, sources, withdrawn = bytearray(), bytearray(), bytearray(), bytearray()
    fetched: list[int] = []
    for row in answer.rows or []:
        ioc_type = extract_binding(row.get("type")).strip().lower()
        if ioc_type not in NETWORK_TYPES:
            continue
        value = threat_ids.normalize_ioc_value(ioc_type, extract_binding(row.get("value")))
        status = extract_binding(row.get("status")).strip().lower()
        if value and status in ("", "active", "withdrawn"):   # "": a July row
            values.append(value)
            kinds.append(KIND_NAMES.index(ioc_type))
            subjects += subject_digest(extract_binding(row.get("t")))
            sources.append(_source_index(extract_binding(row.get("src"))) if status else 0)
            fetched.append(_epoch(extract_binding(row.get("fetched"))))
            withdrawn.append(status == "withdrawn")
    return Rows(tuple(values), bytes(kinds), bytes(subjects), bytes(sources), tuple(fetched), bytes(withdrawn))


def read_assets(store: Any, wanted: Iterable[str], known: dict[str, Rows],
                budget_seconds: float = BUDGET_SECONDS) -> dict[str, Rows]:
    """*known* rows for the assets still wanted, plus rows read now for the rest — one query per
    asset, within the budget, stopping at the first query the store cannot answer."""
    wanted = set(wanted)
    rows = {graph: found for graph, found in known.items() if graph in wanted}
    deadline = time.monotonic() + budget_seconds
    for graph in sorted(graph for graph in wanted if graph not in rows):
        if time.monotonic() >= deadline:
            break
        read = _read_asset(store, graph)
        if read is None:
            break
        rows[graph] = read
    return rows


def indicators_from(assets: dict[str, Rows], scope: VerifiedScope) -> NetworkIndicators:
    """The lists from per-asset *assets*, with the scope's corrections and revocations applied."""
    suppressed = {subject_digest(subject) for subject in scope.suppressed_subjects}
    revoked = scope.revoked_identifiers
    # A changed asset (asset_integrity) is not believed: its rows are left out and the lists read
    # incomplete, so what was enforced before is kept rather than replaced.
    trusted = scope.assertion_graphs - scope.changed_assets
    in_scope = [rows for graph, rows in assets.items() if graph in trusted]
    # A source's withdrawals (rare): (source, type, value) -> its newest withdrawal. An active row is
    # dropped only when its own source withdrew the threat LATER (a tie keeps it, LES-159), so a
    # value stays listed while any source's latest record lists it (ruleset.partitions.superseded).
    withdrawals: dict[tuple[int, str, str], int] = {}
    for rows in in_scope:
        for _digest, kind, value, source, fetched, gone in rows.records():
            if gone:
                key = (source, kind, value)
                withdrawals[key] = max(fetched, withdrawals.get(key, 0))

    def kept(kind: str):
        for rows in in_scope:
            for subject, ioc_type, value, source, fetched, gone in rows.records():
                if gone or ioc_type != kind or subject in suppressed:
                    continue
                if source and withdrawals.get((source, kind, value), -1) > fetched:
                    continue
                # A malformed or non-public address is never enforced (threat_ids.is_rule_value), as in the compile.
                if threat_ids.is_rule_value(ioc_type, value) and threat_ids.ioc_identifier(ioc_type, value) not in revoked:
                    yield value

    # Each frozenset is built straight from the rows: no second, mutable copy of 1 M names at once.
    domains, ips, endpoints = frozenset(kept("domain")), frozenset(kept("ip")), frozenset(kept("endpoint"))
    read = sum(1 for graph in assets if graph in trusted)
    # An EMPTY scope is never the whole graph (KI-686, Linux round L4: on a fresh install, before the
    # first sync started, 0 of 0 assets read said complete — the overview and the helper's plan both
    # said "complete", so the helper would have been told to drop the lists it keeps).
    return NetworkIndicators(domains=domains, ips=ips, endpoints=endpoints, assets=len(scope.assertion_graphs),
                             read=read, complete=bool(scope.assertion_graphs) and read == len(scope.assertion_graphs),
                             built_at=time.time())


def _without_indicators(scope: VerifiedScope) -> set[str]:
    """Assets the scope's per-asset facts count no indicators in (nothing to read there)."""
    facts = getattr(scope, "asset_facts", None) or {}
    return {graph for graph, fact in facts.items()
            if graph in scope.assertion_graphs and not getattr(fact, "counts", {}).get("ioc", 1)}


def _scope_key(scope: VerifiedScope) -> tuple:
    return (scope.context_graph_id, scope.store_url, scope.assertion_graphs, scope.suppressed_subjects, scope.revoked_identifiers)


def _build(scope: VerifiedScope, store_factory: Callable[[str], Any]) -> None:
    try:
        with _lock:
            known = dict(_state["assets"])
        empty = {graph: EMPTY_ROWS for graph in _without_indicators(scope) if graph not in known}
        assets = read_assets(store_factory(current_store_url(scope.store_url)), scope.assertion_graphs, {**known, **empty})
        found = indicators_from(assets, scope)
        with _lock:
            _state["assets"] = assets
            _state["value"] = found
            _state["key"] = _scope_key(scope) if found.complete else None   # partial: build again next ask
    except Exception:   # fail open: a page keeps the last lists, never an empty "nothing is malicious"
        logger.warning("blackbox: could not build the verified network indicators", exc_info=True)
    finally:
        with _lock:
            _state["building"] = False
        _built.set()


def network_indicators(scope: Optional[VerifiedScope], store_factory: Optional[Callable[[str], Any]] = None,
                       wait: bool = True) -> Optional[NetworkIndicators]:
    """The verified domains and IPs for *scope*, or None before any could be read.

    A complete list for this scope is answered at once. Otherwise one background build starts
    (or the running one is joined); *wait* True waits for it — up to :data:`WAIT_SECONDS`, so
    only on a thread nobody waits for (``dashboard.shields_routes.plan_graph``, BB-373) — False answers what is known now (a page). *store_factory* builds the store client (tests hand in a fake).
    """
    if scope is None or not scope.context_graph_id or not scope.store_url or not scope.assertion_graphs:
        return None
    with _lock:
        if _state["key"] == _scope_key(scope):
            return _state["value"]
        start = not _state["building"]
        if start:
            _state["building"] = True
            _built.clear()
    if start:
        factory = store_factory or (lambda url: StoreClient(url, timeout=QUERY_TIMEOUT_SECONDS))
        threading.Thread(target=_build, args=(scope, factory), name="blackbox-network-lists", daemon=True).start()
    if wait:
        _built.wait(WAIT_SECONDS)
    with _lock:
        return _state["value"]


def forget() -> None:
    """Drops everything read (tests, and a context-graph change)."""
    with _lock:
        _state.update(assets={}, key=None, value=None, building=False)
    _built.set()


#: How long one "can the threat graph be asked now?" answer is reused (pages ask every second or two).
REACHABLE_CACHE_SECONDS = 10.0
#: How long the probe waits for the local store: it is on this Mac, so a slow answer is a down one.
REACHABLE_TIMEOUT_SECONDS = 1.0
#: The cheapest question a SPARQL store can answer: no graph pattern, one constant row.
PROBE_QUERY = "SELECT (1 AS ?ok) WHERE {}"
_reachable: dict[str, Any] = {"url": None, "at": 0.0, "value": None}


def graph_reachable(scope: Optional[VerifiedScope], store_factory: Optional[Callable[[str], Any]] = None,
                    now: Optional[float] = None) -> Optional[bool]:
    """True when the local store holding the threat graph answers now, False when it does not,
    None when no store is configured yet. Cached for :data:`REACHABLE_CACHE_SECONDS`.

    WHY (E2E recheck 2026-11-21): the lists above are kept in memory after the node goes down —
    rightly, so DNS Shield and the firewall keep blocking — and the overview said the graph was
    "ready" while the node was off. This answers the separate question "can it be read now?"."""
    if scope is None or not scope.store_url:
        return None
    moment = time.time() if now is None else now
    with _lock:
        if _reachable["url"] == scope.store_url and moment - _reachable["at"] < REACHABLE_CACHE_SECONDS:
            return _reachable["value"]
    factory = store_factory or (lambda url: StoreClient(url, timeout=REACHABLE_TIMEOUT_SECONDS))
    value = factory(current_store_url(scope.store_url)).select(PROBE_QUERY).known
    with _lock:
        _reachable.update(url=scope.store_url, at=moment, value=value)
    return value

