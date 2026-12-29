"""Exact verified-rule lookups against the node's local store.

Pattern: Facade — detection asks two questions (``dependencies``, ``iocs``)
and never sees SPARQL, the scope filter or the row builder. Equivalence with
the compiled rules is by REUSE, not by a second implementation: the matching
subjects' triples come back and go through :func:`partitions.rows_from_triples`
and :func:`row_adapters._row_to_rule`, exactly as the compiler did.

Safety:

* untrusted values (what the agent is doing) enter a query only as escaped
  string literals (``sparql_string_literal``, LES-001/002), never as IRIs or
  query text;
* every query names its predicates and carries a LIMIT (LES-013);
* a row counts only when its graph is in the scope, its subject is not
  suppressed and its identifier not revoked;
* a store that no longer holds the assets verified before gives ``COULD_NOT_TELL``, never "clean"
  (:func:`.presence.missing_from_store`);
* a store that failed or timed out gives ``COULD_NOT_TELL`` — hits found
  before the failure are still hits, but the absence of a hit proves nothing;
* every outcome is recorded in :data:`.health.HEALTH`, so a degraded store is
  visible to `blackbox status` and the dashboard, never silent.
"""

from __future__ import annotations

import logging
import random
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Any, Iterable, Optional, Sequence

from ...kernel import constants
from ...kernel import crypto_secrets, threat_ids
from ...kernel.dkg_client import extract_binding
from ...kernel.sparql_text import sparql_string_literal as literal
from ...kernel.store import StoreClient, current_store_url, explain_failure
from .. import row_adapters
from ..partitions import rows_from_triples, superseded
from .asset_integrity import WITNESSES, changed_reason, present_sparql
from .presence import gone_from, gone_reason, missing_from_store
from .health import HEALTH, LookupHealth
from .scope import VerifiedScope

logger = logging.getLogger(__name__)

HIT = "hit"
CLEAN = "clean"
COULD_NOT_TELL = "could-not-tell"

#: Values per query. A 50-value IOC batch answered in 17 ms on the bench.
CHUNK = 200
#: Queries of one lookup asked at once (the store answers them side by side). WHY (security round
#: 4 timing, 2026-11-23): a 2,000-package lockfile is ~20 queries; asked one after another they were
#: 40 of the 67 ms a cold check took on a 4-CPU VM (target < 50 ms).
PARALLEL_QUERIES = 4
#: The most values one call looks up — the content scanner's own candidate cap.
MAX_VALUES = 4000
#: Rows per query: candidates × ~15 triples each, with headroom. An answer this long may be cut short.
ROW_LIMIT = 20_000
#: The reason a lookup gives when one value's answer reached :data:`ROW_LIMIT` — the store
#: answered (its health is fine), but the answer may be missing rows.
CUT_SHORT = f"one value's answer reached the {ROW_LIMIT:,}-row limit"
#: EVM addresses per call also asked for in their EIP-55 spelling (~0.3 ms each).
CHECKSUM_SPELLINGS = 64
#: While the store is degraded, one lookup probes it at most this often; the rest answer
#: could-not-tell at once. Why: a wedged store (port open, not answering — the restart-recovery
#: window) otherwise costs every tool call the 2 s timeout per chunk, dependency and IOC each.
RETRY_AFTER_SECONDS = 10.0
#: The longest a re-measure (:func:`remeasure`) waits for the store.
REMEASURE_TIMEOUT_SECONDS = 5.0

_DP = constants.DEFENDER_PREDICATES
_BP = constants.BLACKBOX_PREDICATES

DependencyCandidate = tuple[str, str, str]   # (ecosystem, package name, version or "*")


@dataclass(frozen=True)
class LookupAnswer:
    """``rules`` — matched public rules keyed as the compiled dicts were
    (``eco:name@version`` for dependencies, ``ioc:type:value`` for IOCs);
    ``outcome`` — ``HIT`` / ``CLEAN`` / ``COULD_NOT_TELL``; ``reason`` — the
    store's reason when it could not tell."""

    rules: dict[str, dict[str, Any]] = field(default_factory=dict)
    outcome: str = CLEAN
    reason: str = ""

    @property
    def known(self) -> bool:
        return self.outcome != COULD_NOT_TELL


_POOL: Optional[ThreadPoolExecutor] = None
_POOL_LOCK = threading.Lock()


def _pool() -> ThreadPoolExecutor:
    """The one small pool every lookup in this process shares (made on first use)."""
    global _POOL
    with _POOL_LOCK:
        if _POOL is None:
            _POOL = ThreadPoolExecutor(max_workers=PARALLEL_QUERIES, thread_name_prefix="blackbox-store-lookup")
        return _POOL


class VerifiedLookup:
    """Exact lookups for one scope against one store. Stateless; build one per
    ruleset generation (:func:`compiler.Ruleset.live_lookup`)."""

    def __init__(self, scope: VerifiedScope, store: StoreClient, health: Optional[LookupHealth] = None,
                 fallback: Any = None) -> None:
        self.scope = scope
        self.store = store
        self.health = health or HEALTH
        #: The opt-in on-disk index (:class:`.fallback_index.FallbackIndex`), None by default.
        self.fallback = fallback

    def dependencies(self, candidates: Sequence[DependencyCandidate]) -> LookupAnswer:
        """Public dependency rules for exactly these ``(ecosystem, name, version)``
        triples; pass ``"*"`` as the version for a whole-package rule.

        The store is asked once per PACKAGE (``(name, ecosystem)``), every version it lists for it
        coming back, and only the asked-for keys are kept. WHY (KI-619, security round 5): a
        lockfile's check asks each package twice — its version and ``"*"`` — so a 2,000-package
        lockfile was 4,000 values in 20 queries, the bulk of its ~64 ms cold check on a 4-CPU VM
        (target < 50 ms); per package it is 2,000 values in 10."""
        tuples: list[tuple[str, str, str]] = []
        wanted: set[str] = set()
        for ecosystem, name, version in candidates[:MAX_VALUES]:
            ecosystem = ecosystem.strip().lower()
            wanted.add(threat_ids.dependency_key(ecosystem, name, version))
            for spelling in self.scope.spellings(ecosystem, name):
                tuples.append((spelling, ecosystem, version.strip()))
        packages = list(dict.fromkeys((pkg, eco) for pkg, eco, _version in tuples))
        answer = self._run(packages, _dependency_sparql, "dependency", fallback_items=tuples)
        ranges = threat_ids.version_ranges(candidates)
        rules = {key: rule for key, rule in answer.rules.items() if key in wanted or threat_ids.in_version_range(key, ranges)}
        outcome = answer.outcome if not answer.known else HIT if rules else CLEAN
        return LookupAnswer(rules, outcome, answer.reason)

    def packages(self, packages: Sequence[tuple[str, str]]) -> LookupAnswer:
        """Public dependency rules of these ``(ecosystem, name)`` packages, ANY version: a whole-package rule and
        every listed version (a person asking about a bare name, ``ruleset.lookup_value``). The same one query per
        package as :meth:`dependencies`, keeping every key of the package instead of the asked-for ones."""
        prefixes: set[str] = set()
        tuples: list[tuple[str, str, str]] = []
        for ecosystem, name in packages[:MAX_VALUES]:
            ecosystem = ecosystem.strip().lower()
            prefixes.add(threat_ids.dependency_key(ecosystem, name, ""))   # "eco:name@": every version's key
            tuples += [(spelling, ecosystem, "*") for spelling in self.scope.spellings(ecosystem, name)]
        answer = self._run(list(dict.fromkeys((pkg, eco) for pkg, eco, _version in tuples)), _dependency_sparql,
                           "dependency", fallback_items=tuples)
        rules = {key: rule for key, rule in answer.rules.items() if key.rpartition("@")[0] + "@" in prefixes}
        outcome = answer.outcome if not answer.known else HIT if rules else CLEAN
        return LookupAnswer(rules, outcome, answer.reason)

    def iocs(self, identifiers: Sequence[str]) -> LookupAnswer:
        """Public IOC rules among these ``ioc:type:value`` identifiers (already
        normalised by ``threat_ids.ioc_identifier``). The store is asked by
        value — for an EVM wallet/contract by both spellings a feed may have
        stored (:func:`_stored_spellings`); the answer is keyed by the
        identifier the graph gives the rule, which the row builder normalises."""
        values = list(dict.fromkeys(_stored_spellings(identifiers[:MAX_VALUES])))
        return self._run(values, _ioc_sparql, "ioc")

    def _run(self, items: Sequence[Any], build_query: Any, category: str,
             fallback_items: Optional[Sequence[Any]] = None) -> LookupAnswer:
        if not items:
            return LookupAnswer({}, CLEAN)
        distrusted = (changed_reason(self.scope.changed_assets, self.scope.asset_facts) if self.scope.changed_assets
                      else self.scope.listing_problem)
        skipped = None if not self.scope.ready else self._while_degraded()   # not-ready is its own answer, recorded as before
        if skipped is not None:
            answer = skipped                                   # the breaker: the store did not answer; not asked, not recorded
        else:
            answer, lost = self._ask(items, build_query, category)
            distrusted = distrusted or lost
            self._record(answer, distrusted)
        if distrusted:
            # An asset whose content changed in the store hides what was cut from it (none of its rows
            # were served), and a list or a store that lost records hides whole assets: nothing here is
            # "clean". The hits found stand.
            return LookupAnswer(answer.rules, COULD_NOT_TELL, distrusted)
        if not answer.known and self.fallback is not None:
            return self._from_fallback(items if fallback_items is None else fallback_items, category, answer)
        return answer

    def _record(self, answer: LookupAnswer, distrusted: str) -> None:
        """The store's health after a lookup that asked it. A store that answered (an answer cut at the
        row limit is an answer) while assets are *distrusted* raises the alarm naming them, but never
        the breaker: every lookup still runs and keeps its hits (BB-095). A front that did not answer
        is named, so the alarm says what to look at (DEC-140)."""
        answered = answer.known or answer.reason == CUT_SHORT
        if answered and distrusted:
            self.health.record(False, distrusted, store_answers=True)
        else:
            self.health.record(answered, answer.reason if answer.known else explain_failure(current_store_url(self.scope.store_url), answer.reason))

    def _while_degraded(self) -> Optional[LookupAnswer]:
        """The could-not-tell answer to give without asking, while the store does not answer and
        its last probe is younger than :data:`RETRY_AFTER_SECONDS`; None = ask."""
        state = self.health.read()
        if not state.degraded or state.store_answers or time.time() - state.last_at >= RETRY_AFTER_SECONDS:
            return None
        return LookupAnswer({}, COULD_NOT_TELL,
                            f"store degraded ({state.reason or 'did not answer'}); next probe in "
                            f"{RETRY_AFTER_SECONDS:.0f} s")

    def _from_fallback(self, items: Sequence[Any], category: str, store_answer: LookupAnswer) -> LookupAnswer:
        """The last resort (B9): the operator-enabled index answers; hits the store
        found before failing are kept; absence from a partial index stays could-not-tell."""
        if category == "dependency":
            fallback = self.fallback.dependencies([(eco, pkg, ver) for pkg, eco, ver in items])
        else:
            fallback = self.fallback.ioc_values(list(items))
        rules = {**fallback.rules, **store_answer.rules}
        return LookupAnswer(rules, HIT if rules else fallback.outcome, fallback.reason)

    def _ask(self, items: Sequence[Any], build_query: Any, category: str) -> tuple[LookupAnswer, str]:
        """``(the store's answer, why its "clean" can not stand though it answered: verified assets
        gone from it, "" = none)``."""
        if not self.scope.ready:
            return LookupAnswer({}, COULD_NOT_TELL, "verified scope not ready"), ""
        rules: dict[str, dict[str, Any]] = {}
        chunks = [items[start:start + CHUNK] for start in range(0, len(items), CHUNK)]
        queries = [build_query(chunk) for chunk in chunks]
        answers = _pool().map(self.store.select, queries) if len(queries) > 1 else map(self.store.select, queries)
        for chunk, answer in zip(chunks, answers):   # in query order: the first could-not-tell is the answer, as before
            part = self._chunk_answer(chunk, build_query, category, answer)
            rules.update(part.rules)
            if not part.known:
                return LookupAnswer(rules, COULD_NOT_TELL, part.reason), ""
        # Whatever was found: the caller asked about several packages and versions, and what is not among
        # these rules is only clean in a store that still holds what was verified.
        missing, answered = missing_from_store(self.store, self.scope.asset_facts, self.scope.assertion_graphs)
        if missing and not answered:
            return LookupAnswer(rules, COULD_NOT_TELL, missing), ""
        return LookupAnswer(rules, HIT if rules else CLEAN), missing

    def _chunk_answer(self, chunk: Sequence[Any], build_query: Any, category: str, answer: Any) -> LookupAnswer:
        """The rules in one chunk's store *answer*. An answer of :data:`ROW_LIMIT` rows may be cut
        short (review 2026-11-26), so its chunk is asked again in halves; one value whose answer is
        still cut could not tell (its hits are kept) — a cut answer is never "clean" (LES-011)."""
        if not answer.known:
            return LookupAnswer({}, COULD_NOT_TELL, answer.reason)
        rows = answer.rows or []
        if len(rows) < ROW_LIMIT:
            return LookupAnswer(self._rules_from(rows, category), CLEAN)
        if len(chunk) == 1:
            return LookupAnswer(self._rules_from(rows, category), COULD_NOT_TELL, CUT_SHORT)
        half = len(chunk) // 2
        parts = [self._chunk_answer(part, build_query, category, self.store.select(build_query(part)))
                 for part in (chunk[:half], chunk[half:])]
        rules = {key: rule for part in parts for key, rule in part.rules.items()}
        unknown = next((part for part in parts if not part.known), None)
        return LookupAnswer(rules, CLEAN, "") if unknown is None else LookupAnswer(rules, COULD_NOT_TELL, unknown.reason)

    def _rules_from(self, rows: Iterable[dict[str, str]], category: str) -> dict[str, dict[str, Any]]:
        """Triples → rules through the compiler's own builders, scope applied
        (a FLAG-tier asset's rules capped at flag, a signed asset's served from
        their signed payload, a transplanted row dropped — :meth:`VerifiedScope.as_tier_allows`)."""
        by_graph: dict[str, list[tuple[str, str, str]]] = {}
        for row in rows:
            graph = extract_binding(row.get("g"))
            subject = extract_binding(row.get("t"))
            if graph not in self.scope.assertion_graphs or subject in self.scope.suppressed_subjects \
                    or graph in self.scope.changed_assets:
                continue
            by_graph.setdefault(graph, []).append((subject, extract_binding(row.get("p")), row.get("o") or ""))
        built = [(graph, built_row) for graph, triples in by_graph.items() for built_row in rows_from_triples(graph, triples)]
        # Every record about one value comes back in one answer, so a source's newer record wins here
        # exactly as in the compile (partitions.superseded), across assets.
        replaced = superseded(built_row for _graph, built_row in built)
        rules: dict[str, dict[str, Any]] = {}
        for graph, built_row in built:
            if extract_binding(built_row.get("threat")) in replaced:
                continue
            mapped = row_adapters._row_to_rule(built_row, "public")
            if mapped is None or mapped[0] != category:
                continue
            _category, key, rule = mapped
            if rule.get("identifier") in self.scope.revoked_identifiers:
                continue
            allowed = self.scope.as_tier_allows(graph, category, key, rule)
            if allowed is not None:
                rules.setdefault(key, allowed)
        return rules


def _stored_spellings(identifiers: Sequence[str]) -> list[str]:
    """The literal values to ask the store for these identifiers: each value as
    normalised (lower-case for an EVM address) and, for the first
    :data:`CHECKSUM_SPELLINGS` EVM wallets/contracts, its EIP-55 checksum spelling too.

    WHY both (KI-387): the store compares literals exactly, and a feed may publish an
    address checksummed. Asking for the two spellings in the VALUES list keeps the
    query an exact, bounded lookup; a LCASE() comparison would scan the shared store
    and can get it restarted (LES-040). Any other casing is not found."""
    out: list[str] = []
    checksummed = 0
    for identifier in identifiers:
        parts = identifier.split(":", 2)
        if len(parts) != 3:
            continue
        out.append(parts[2])
        if parts[1] in ("wallet", "contract") and checksummed < CHECKSUM_SPELLINGS:
            spelling = crypto_secrets.checksum_address(parts[2])
            if spelling and spelling != parts[2]:
                out.append(spelling)
                checksummed += 1
    return out


def _dependency_sparql(packages: Sequence[tuple[str, str]]) -> str:
    """Every rule of these ``(package, ecosystem)`` pairs, whatever version it names (the caller
    keeps the versions it asked for): July records (d:package) and bb ones (bb:packageName).

    WHY each branch is a whole pattern with its own VALUES (FIX-0555, measured on blackbox-dev's
    Oxigraph, ~2.6 M records): with one VALUES outside a UNION of the two record shapes, the store
    did not carry the names into the branches and scanned — over 60 s, so every package lookup
    timed out and found nothing; this shape answers the same 12 rows in 0.01 s."""
    values = " ".join(f"({literal(pkg)} {literal(eco)})" for pkg, eco in packages)
    branches = " UNION ".join(
        f"{{ VALUES (?pkg ?eco) {{ {values} }} GRAPH ?g {{ ?t <{name}> ?pkg ; <{ecosystem}> ?eco . ?t ?p ?o . }} }}"
        for name, ecosystem in ((f"{_DP}package", f"{_DP}ecosystem"), (f"{_BP}packageName", f"{_BP}ecosystem")))
    return f"SELECT ?g ?t ?p ?o WHERE {{ {branches} }} LIMIT {ROW_LIMIT}"


def _ioc_sparql(values: Sequence[str]) -> str:
    literals = " ".join(literal(value) for value in values)
    return f"""SELECT ?g ?t ?p ?o WHERE {{
  VALUES ?val {{ {literals} }}
  GRAPH ?g {{
    {{ ?t <{_DP}value> ?val . }} UNION {{ ?t <{_BP}normalizedValue> ?val . }}
    ?t ?p ?o .
  }}
}} LIMIT {ROW_LIMIT}"""


def remeasure(scope: Any, *, store: Optional[Any] = None, health: LookupHealth = HEALTH) -> Optional[bool]:
    """Ask the store once whether it answers again, while lookups are paused because it did not;
    True / False is what it said (recorded like a lookup), None when nothing was due or a lookup recorded something newer
    while the store was asked (:meth:`LookupHealth.record_measured`).

    BB-098 (LES-166): the breaker re-asked the store only when an agent's action made a lookup,
    so after a store restart with no action, status and the dashboard said "paused" (and the
    DEGRADED banner showed) for as long as nothing happened. A beat calls this. It asks only when
    the breaker would (the store did not answer, the last try is :data:`RETRY_AFTER_SECONDS` old),
    never for a store that answers while assets are distrusted (BB-095, the listing and integrity
    proofs end that one), and reads the presence of :data:`WITNESSES` verified assets chosen at random, a shape the read
    front relays. It reads the state every process shares (an agent's lookup may have paused them since this process
    last looked), and ends a pause only when every asset asked is there: a store that answers without them (emptied)
    is still not the graph (LES-159), and is recorded as the assets-missing state a lookup records (BB-095)."""
    state = health.reload()
    graphs = sorted(getattr(scope, "assertion_graphs", None) or ())
    store_url = getattr(scope, "store_url", "") or ""
    if (not state.degraded or state.store_answers or time.time() - state.last_at < RETRY_AFTER_SECONDS
            or not getattr(scope, "ready", False) or not graphs or not (store or store_url)):
        return None
    asked = random.sample(graphs, min(WITNESSES, len(graphs)))
    answer = (store or StoreClient(current_store_url(store_url))).select(present_sparql(asked),
                                                                          timeout=REMEASURE_TIMEOUT_SECONDS)
    if not answer.known:
        recorded = health.record_measured(state, False, explain_failure(current_store_url(store_url), answer.reason))
        return False if recorded else None
    gone = gone_from(asked, answer.rows)
    recorded = (health.record_measured(state, False, gone_reason(gone, asked), store_answers=True) if gone
                else health.record_measured(state, True))
    return (not gone) if recorded else None
