"""A verified asset whose content changed in the local store after it was read is never answered as clean or as verified.

Security finding (LOOP-002 cycle 4, depth under map N1; extends a private
security finding (2026-12-03) and cycle 1's (2026-12-12)): any local
program can send SPARQL UPDATE to the node's store. The live lookup trusts a verified asset by its
graph NAME only (``VerifiedScope.assertion_graphs``). The facts it recorded when it first read the
asset (``AssetFacts.counts``) are never compared with the store again. So:

* a writer that DELETES one verified rule makes the check answer CLEAN: the package installs, and
  nothing tells the person the graph was cut;
* a writer that INSERTS a rule into an asset whose tier is legacy BLOCK or not yet decided gets it
  served at full blocking strength, as "verified".

Contract: once an asset's recorded facts disagree with what the store holds for it, a lookup in it
answers COULD_NOT_TELL (pre-action events then refuse, LES-PENDING-d0a9dd), never CLEAN and never a
verified HIT. Red on fcc7e81d31. The fix compares a content fingerprint at REFRESH
(``live/asset_integrity.py``), so the scope is built through ``refresh_scope`` — under the same three
assertions — on a real SPARQL engine (rdflib) answering the fingerprint, facts and lookup queries
(LES-182: the real query, not a stand-in that matches literals).
"""

from __future__ import annotations

import json

import pytest

from plugins.blackbox.kernel.store import StoreAnswer, StoreClient
from plugins.blackbox.kernel.store.client import _parse_results
from plugins.blackbox.ruleset import live
from plugins.blackbox.ruleset.live import asset_facts, asset_integrity, health, network_lists
from plugins.blackbox.ruleset.live import lookup as live_lookup
from tests.plugins.test_blackbox_live_lookup import CG, GRAPHS, PART_A, PART_B, SCOPE, _dep

rdflib = pytest.importorskip("rdflib")

WATCHED = ("npm", "wallet-security-checker", "2.0.3")
STORE_URL = "http://127.0.0.1:7878/query"


class _RealStore(StoreClient):
    """The named-graph triples in an rdflib dataset: every query is answered by a SPARQL engine."""

    def __init__(self, graphs: dict) -> None:
        super().__init__(STORE_URL)
        self.dataset = rdflib.Dataset()
        for name, triples in graphs.items():
            graph = self.dataset.graph(rdflib.URIRef(name))
            for subject, predicate, obj in triples:
                term = rdflib.Literal(json.loads(obj)) if obj.startswith('"') else rdflib.URIRef(obj)
                graph.add((rdflib.URIRef(subject), rdflib.URIRef(predicate), term))

    def select(self, sparql: str, *, timeout=None) -> StoreAnswer:
        return _parse_results(self.dataset.query(sparql).serialize(format="json"))


class _Node:
    """The node's API as the refresh uses it: its status, and the catch-ups it is asked for."""

    def __init__(self) -> None:
        self.catchups: list[str] = []

    def status(self, timeout=None) -> dict:
        return {"storeUrl": STORE_URL}

    def subscribe_context_graph(self, graph: str, **_options) -> dict:
        self.catchups.append(graph)
        return {}


@pytest.fixture(autouse=True)
def _quiet_and_fresh(monkeypatch, tmp_path):
    """No pauses between store queries, and one lookup health record and Blackbox home of the test's own."""
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    (tmp_path / "bb").mkdir()
    monkeypatch.setattr(asset_facts, "PAUSE_SECONDS", 0.0)
    monkeypatch.setattr(asset_integrity, "PAUSE_SECONDS", 0.0)
    fresh = live.LookupHealth(tmp_path / "lookup-state.json")
    monkeypatch.setattr(live_lookup, "HEALTH", fresh)
    monkeypatch.setattr(health, "HEALTH", fresh)
    return fresh


def _refresh(node: _Node, previous, graphs: dict):
    return live.refresh_scope(node, CG, previous=previous, confirmed=[PART_A, PART_B],
                              suppressed=SCOPE.suppressed_subjects, revoked=SCOPE.revoked_identifiers,
                              store=_RealStore(graphs))


def _without(subject: str) -> dict:
    return {**GRAPHS, PART_A: [triple for triple in GRAPHS[PART_A] if triple[0] != subject]}


@pytest.fixture
def node():
    return _Node()


@pytest.fixture
def first_read(node):
    """The scope as the first refresh left it: every asset's facts and fingerprint recorded."""
    scope = _refresh(node, _refresh(node, None, GRAPHS), GRAPHS)      # two equal readings: believed
    assert all(scope.asset_facts[graph].fingerprint for graph in (PART_A, PART_B))
    return scope


def test_the_untouched_store_still_answers_the_rule(node, first_read):
    """The known-good case: the facts and the store agree, so the rule is a HIT."""
    scope = _refresh(node, first_read, GRAPHS)
    assert live.VerifiedLookup(scope, _RealStore(GRAPHS)).dependencies([WATCHED]).outcome == live.HIT
    assert scope.changed_assets == frozenset() and node.catchups == []


def test_a_verified_rule_deleted_from_the_store_is_not_answered_clean(node, first_read, _quiet_and_fresh):
    cut = _without("urn:defender:signal:a1")
    scope = _refresh(node, first_read, cut)
    answer = live.VerifiedLookup(scope, _RealStore(cut)).dependencies([WATCHED])
    assert answer.outcome != live.CLEAN, "a rule cut out of the local store reads as a clean package"
    assert answer.outcome == live.COULD_NOT_TELL and scope.changed_assets == frozenset({PART_A})
    assert _quiet_and_fresh.read().degraded and "changed in the local store" in _quiet_and_fresh.read().problem()
    assert node.catchups == [CG]                                   # the node is asked to fetch it again


def test_a_rule_inserted_into_a_verified_asset_is_not_served_as_verified(node, first_read):
    forged = {**GRAPHS, PART_A: GRAPHS[PART_A] + _dep("urn:defender:signal:forged", "left-pad", "1.3.0")}
    scope = _refresh(node, first_read, forged)
    answer = live.VerifiedLookup(scope, _RealStore(forged)).dependencies([("npm", "left-pad", "1.3.0")])
    assert answer.outcome != live.HIT, "a rule written into the local store is served as a verified block"
    assert answer.rules == {}


def test_a_value_changed_in_place_changes_the_fingerprint(node, first_read):
    """Same number of triples, one value rewritten (the version a rule names): still caught."""
    moved = {**GRAPHS, PART_A: [(s, p, '"9.9.9"' if (s, p) == ("urn:defender:signal:a1", "urn:defender:p:version") else o)
                                for s, p, o in GRAPHS[PART_A]]}
    assert len(moved[PART_A]) == len(GRAPHS[PART_A])
    assert _refresh(node, first_read, moved).changed_assets == frozenset({PART_A})


def test_an_asset_that_matches_again_is_trusted_again_and_the_node_is_asked_once(node, first_read):
    cut = _without("urn:defender:signal:a1")
    tampered = _refresh(node, first_read, cut)
    still = _refresh(node, tampered, cut)
    assert still.changed_assets == frozenset({PART_A}) and node.catchups == [CG]   # rate-limited
    restored = _refresh(node, still, GRAPHS)
    assert restored.changed_assets == frozenset()
    assert live.VerifiedLookup(restored, _RealStore(GRAPHS)).dependencies([WATCHED]).outcome == live.HIT


def test_the_changed_verdict_survives_the_scope_being_saved_and_read_back(node, first_read):
    tampered = _refresh(node, first_read, _without("urn:defender:signal:a1"))
    again = live.VerifiedScope.from_json(json.loads(json.dumps(tampered.to_json())))
    assert again.changed_assets == frozenset({PART_A}) and again.refetch_at == tampered.refetch_at
    assert again.asset_facts[PART_B].fingerprint == first_read.asset_facts[PART_B].fingerprint


def test_a_changed_asset_leaves_the_network_lists_incomplete(node, first_read):
    tampered = _refresh(node, first_read, _without("urn:defender:signal:a1"))
    found = network_lists.indicators_from({PART_A: network_lists.EMPTY_ROWS, PART_B: network_lists.EMPTY_ROWS}, tampered)
    assert not found.complete and found.read == 1


def test_the_fingerprint_query_is_bound_to_the_asked_graphs():
    """One aggregate per batch, VALUES-bound: never a whole-store scan (LES-184/186)."""
    query = asset_integrity.fingerprint_sparql([PART_A, PART_B])
    assert f"VALUES ?g {{ <{PART_A}> <{PART_B}> }}" in query and "GRAPH ?g" in query and "GROUP BY ?g" in query


def test_an_asset_still_empty_at_its_first_read_is_fingerprinted_when_its_data_arrives(node):
    """The listing can name an asset before its triples land: "empty" is never recorded as its content."""
    early = _refresh(node, None, {**GRAPHS, PART_B: []})
    assert early.asset_facts[PART_B].fingerprint == "" and early.changed_assets == frozenset()
    arrived = _refresh(node, _refresh(node, early, GRAPHS), GRAPHS)          # two equal readings once it is there
    assert arrived.asset_facts[PART_B].fingerprint and arrived.changed_assets == frozenset()
    assert _refresh(node, arrived, {**GRAPHS, PART_B: []}).changed_assets == frozenset({PART_B})   # then emptied: a cut


# ------------------------------------------------- review fixes (2026-12-12, on 67b029f41a)


def _settled(node, graphs, times=2):
    scope = None
    for _ in range(times):
        scope = _refresh(node, scope, graphs)
    return scope


def test_a_half_arrived_asset_is_never_taken_as_its_content(node):
    """G1: the listing can name an asset while its triples are still landing. Its content is
    believed only once two readings agree, so the rest arriving is not a change."""
    half = {**GRAPHS, PART_A: GRAPHS[PART_A][: len(GRAPHS[PART_A]) // 2]}
    early = _refresh(node, None, half)
    arrived = _refresh(node, early, GRAPHS)
    assert arrived.changed_assets == frozenset() and node.catchups == []
    settled = _refresh(node, arrived, GRAPHS)
    assert settled.asset_facts[PART_A].fingerprint                       # two equal readings: believed now
    assert _refresh(node, settled, _without("urn:defender:signal:a1")).changed_assets == frozenset({PART_A})


def test_after_a_store_rebuild_the_fingerprints_are_read_again(node):
    """G1: ``blackbox sync --rebuild-store`` forgets the saved fingerprints: the new copy is read afresh."""
    tampered = _refresh(node, _settled(node, GRAPHS), _without("urn:defender:signal:a1"))
    assert tampered.changed_assets == frozenset({PART_A})
    live.forget_asset_fingerprints()
    renewed = _refresh(node, tampered, _without("urn:defender:signal:a1"))
    assert renewed.changed_assets == frozenset() and not renewed.asset_facts[PART_A].fingerprint
    settled = _refresh(node, renewed, _without("urn:defender:signal:a1"))
    assert settled.asset_facts[PART_A].fingerprint and settled.changed_assets == frozenset()


class _SlowFor(_RealStore):
    """A store whose fingerprint query times out whenever it names *slow*."""

    def __init__(self, graphs, slow):
        super().__init__(graphs)
        self.slow, self.fingerprints = slow, []

    def select(self, sparql, *, timeout=None):
        if "MD5(" in sparql:
            self.fingerprints.append(sparql)
            if f"<{self.slow}>" in sparql:
                return StoreAnswer(None, "timeout")
        return super().select(sparql, timeout=timeout)


def test_a_batch_that_timed_out_backs_off_and_never_holds_the_others_back(node):
    """G2: a batch that timed out is asked again one asset at a time; the slow asset then waits
    (it is not asked first on every refresh) while the others are checked."""
    facts = _settled(node, GRAPHS).asset_facts
    graphs = frozenset({PART_A, PART_B})
    once = asset_integrity.recheck(_SlowFor(GRAPHS, PART_A), facts, graphs, now=1_000.0)
    assert once[PART_A].check_failures == once[PART_B].check_failures == 1     # next time: each alone
    twice = asset_integrity.recheck(_SlowFor(GRAPHS, PART_A), once, graphs, now=1_001.0)
    assert twice[PART_B].check_failures == 0 and twice[PART_B].checked_at == 1_001.0
    assert twice[PART_A].retry_at > 1_001.0                                    # the slow one backs off
    later = _SlowFor(GRAPHS, PART_A)
    thrice = asset_integrity.recheck(later, twice, graphs, now=1_002.0)
    assert all(f"<{PART_A}>" not in query for query in later.fingerprints)    # not asked while it waits
    assert thrice[PART_B].checked_at == 1_002.0                                # the others still are
    due = _SlowFor(GRAPHS, "urn:none")
    asset_integrity.recheck(due, thrice, graphs, now=twice[PART_A].retry_at + 1)
    alone = [query for query in due.fingerprints if f"<{PART_A}>" in query]
    assert alone and all(f"<{PART_B}>" not in query for query in alone)        # retried on its own


def test_a_store_that_is_down_ends_the_round_and_marks_nothing(node):
    facts = _settled(node, GRAPHS).asset_facts

    class _Down(_RealStore):
        def select(self, sparql, *, timeout=None):
            return StoreAnswer(None, "transport: connection refused")
    after = asset_integrity.recheck(_Down(GRAPHS), facts, frozenset({PART_A, PART_B}), now=1_000.0)
    assert after == facts


def test_no_pause_follows_the_last_query(monkeypatch, node):
    facts = _settled(node, GRAPHS).asset_facts
    monkeypatch.setattr(asset_integrity, "PAUSE_SECONDS", 0.5)
    pauses = []
    monkeypatch.setattr(asset_integrity.time, "sleep", pauses.append)
    asset_integrity.recheck(_RealStore(GRAPHS), facts, frozenset({PART_A, PART_B}), now=5.0)
    assert pauses == []                                                      # one batch: nothing to pause between
