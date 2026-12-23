"""A verified asset changed in the local store stays distrusted however the writer dodges the fingerprint.

Security finding (LOOP-002 cycle 23, depth under map N1: rule store write protection). The fix
for a private security finding (2026-12-12) (graph/asset-content-fingerprint,
``ruleset/live/asset_integrity.py``) records each confirmed asset's ``"<triples>:<sum of a 24-bit
MD5 slice per triple>"`` and distrusts the asset when the store disagrees. Any local program can
still write the store (private security finding (2026-12-03)). Two routes keep a
changed asset believed:

* **Timeout dodge.** A fingerprint read that times out only backs the asset off (2 h, doubling to
  a day) and keeps it believed. A writer that cuts a rule and pads the same graph until the
  aggregate runs past its timeout is never compared again. That breaks the standing rule that a
  check which cannot read its input has not checked it (LES-PENDING-d0a9dd).
* **Collision.** Swapping one triple for a filler with the same 24-bit MD5 slice keeps both the
  count and the sum. The search takes about 6 s in plain Python (FILLER below was found that
  way), so the alarm does not hold against a writer who knows the method.

Contract: after either change, the asset is among ``asset_integrity.changed_assets`` (its rows are
not served and its lookups answer could-not-tell). Red on graph/asset-content-fingerprint @
7387b3f431. The module does not exist on fcc7e81d31.
"""

from __future__ import annotations

import pytest

from plugins.blackbox.kernel.store import StoreAnswer, StoreClient
from plugins.blackbox.kernel.store.client import _parse_results
from plugins.blackbox.ruleset.live import asset_integrity
from plugins.blackbox.ruleset.live.asset_facts import AssetFacts

rdflib = pytest.importorskip("rdflib")

ASSET = "urn:test:asset-1"
RULE = "urn:test:rule-1"
TRIPLES = ((RULE, "urn:test:identifier", "npm:left-pad-evil"), (RULE, "urn:test:action", "block"),
           (RULE, "urn:test:severity", "high"))
#: A note on the same rule whose MD5 slice equals that of the cut ``action block`` triple.
FILLER = (RULE, "urn:test:note", "n7128266")


class _Store(StoreClient):
    """An rdflib dataset answering the real fingerprint query; ``slow`` makes every query time out."""

    def __init__(self) -> None:
        super().__init__("http://127.0.0.1:7878/query")
        self.dataset = rdflib.Dataset()
        self.graph = self.dataset.graph(rdflib.URIRef(ASSET))
        for triple in TRIPLES:
            self.add(triple)
        self.slow = False

    def add(self, triple) -> None:
        self.graph.add((rdflib.URIRef(triple[0]), rdflib.URIRef(triple[1]), rdflib.Literal(triple[2])))

    def cut(self, triple) -> None:
        self.graph.remove((rdflib.URIRef(triple[0]), rdflib.URIRef(triple[1]), rdflib.Literal(triple[2])))

    def select(self, sparql: str, *, timeout=None) -> StoreAnswer:
        if self.slow:
            return StoreAnswer(None, "timeout")
        return _parse_results(self.dataset.query(sparql).serialize(format="json"))


@pytest.fixture
def believed(tmp_path, monkeypatch):
    """The store and the asset's facts once its fingerprint is believed (two equal readings)."""
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("HERMES_HOME", str(tmp_path / ".hermes"))
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / ".hermes" / "blackbox"))
    monkeypatch.setattr(asset_integrity, "PAUSE_SECONDS", 0.0)
    store = _Store()
    facts = {ASSET: AssetFacts(counts={"npm": 1})}
    for now in (1000.0, 2000.0):
        facts = asset_integrity.recheck(store, facts, [ASSET], now=now)
    assert facts[ASSET].fingerprint and not facts[ASSET].changed
    return store, facts


def test_a_plain_cut_is_caught(believed):
    store, facts = believed
    store.cut(TRIPLES[1])
    facts = asset_integrity.recheck(store, facts, [ASSET], now=3000.0)
    assert ASSET in asset_integrity.changed_assets(facts, [ASSET])


def test_a_cut_whose_check_times_out_is_not_believed(believed):
    store, facts = believed
    store.cut(TRIPLES[1])
    store.slow = True
    now = 3000.0
    for _ in range(6):   # refreshes over more than two days, each back-off over
        facts = asset_integrity.recheck(store, facts, [ASSET], now=now)
        now += asset_integrity.BACKOFF_MAX_SECONDS + 1
    assert ASSET in asset_integrity.changed_assets(facts, [ASSET]), \
        "an asset whose fingerprint can no longer be read is still believed"


def test_a_cut_hidden_by_a_colliding_filler_is_caught(believed):
    store, facts = believed
    store.cut(TRIPLES[1])
    store.add(FILLER)
    facts = asset_integrity.recheck(store, facts, [ASSET], now=3000.0)
    assert ASSET in asset_integrity.changed_assets(facts, [ASSET]), \
        "a rule cut and a 6-second filler added keep the asset's fingerprint"


# ------------------------------------------------ the fix: count first, four slices, distrust on timeouts

class _HashSlowStore(_Store):
    """The count query answers; the hash aggregate times out (a graph padded until it does)."""

    def __init__(self) -> None:
        super().__init__()
        self.asked: list[str] = []

    def select(self, sparql: str, *, timeout=None) -> StoreAnswer:
        self.asked.append("hash" if "MD5" in sparql else "count")
        if "MD5" in sparql and self.slow:
            return StoreAnswer(None, "timeout")
        return _parse_results(self.dataset.query(sparql).serialize(format="json"))


@pytest.fixture
def believed_hash_slow(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("HERMES_HOME", str(tmp_path / ".hermes"))
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / ".hermes" / "blackbox"))
    monkeypatch.setattr(asset_integrity, "PAUSE_SECONDS", 0.0)
    store = _HashSlowStore()
    facts = {ASSET: AssetFacts(counts={"npm": 1})}
    for now in (1000.0, 2000.0):
        facts = asset_integrity.recheck(store, facts, [ASSET], now=now)
    return store, facts


def test_a_padding_that_makes_the_hash_time_out_is_caught_by_the_count_at_once(believed_hash_slow):
    store, facts = believed_hash_slow
    store.add(FILLER)
    store.slow = True
    store.asked.clear()
    facts = asset_integrity.recheck(store, facts, [ASSET], now=3000.0)
    assert ASSET in asset_integrity.changed_assets(facts, [ASSET])
    assert store.asked == ["count"], "a count that differs answers without the heavy hash"


def test_an_unreadable_asset_is_trusted_again_once_it_reads_and_matches(believed):
    store, facts = believed
    store.slow = True
    now = 3000.0
    for _ in range(asset_integrity.DISTRUST_AFTER_TIMEOUTS):
        facts = asset_integrity.recheck(store, facts, [ASSET], now=now)
        now += asset_integrity.BACKOFF_MAX_SECONDS + 1
    assert facts[ASSET].changed == asset_integrity.UNREADABLE
    store.slow = False
    facts = asset_integrity.recheck(store, facts, [ASSET], now=now)
    assert ASSET not in asset_integrity.changed_assets(facts, [ASSET])


def test_one_timed_out_refresh_alone_does_not_distrust(believed):
    store, facts = believed
    store.slow = True
    facts = asset_integrity.recheck(store, facts, [ASSET], now=3000.0)
    assert ASSET not in asset_integrity.changed_assets(facts, [ASSET])


def test_an_asset_never_believed_whose_reads_time_out_is_not_served(tmp_path, monkeypatch):
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    store = _Store()
    store.slow = True
    facts = {ASSET: AssetFacts(counts={"npm": 1})}
    now = 1000.0
    for _ in range(asset_integrity.DISTRUST_AFTER_TIMEOUTS):
        facts = asset_integrity.recheck(store, facts, [ASSET], now=now)
        now += asset_integrity.BACKOFF_MAX_SECONDS + 1
    assert ASSET in asset_integrity.changed_assets(facts, [ASSET])


def test_a_fingerprint_saved_in_the_older_shape_is_read_afresh_never_a_change(tmp_path, monkeypatch):
    from dataclasses import replace
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    monkeypatch.setattr(asset_integrity, "PAUSE_SECONDS", 0.0)
    store = _Store()
    facts = {ASSET: replace(AssetFacts(counts={"npm": 1}), fingerprint="3:12345678", checked_at=500.0)}
    facts = asset_integrity.recheck(store, facts, [ASSET], now=1000.0)
    assert ASSET not in asset_integrity.changed_assets(facts, [ASSET])
    assert facts[ASSET].pending.count(":") == 4 and not facts[ASSET].fingerprint


# ------------------------------------------------ "unreadable" is a read that failed, never a change (BB-120)

def _unreadable(store, facts, now):
    """*facts* once their reads timed out on enough refreshes to be not believed, and the time after."""
    store.slow = True
    for _ in range(asset_integrity.DISTRUST_AFTER_TIMEOUTS):
        facts = asset_integrity.recheck(store, facts, [ASSET], now=now)
        now += asset_integrity.BACKOFF_MAX_SECONDS + 1
    assert facts[ASSET].changed == asset_integrity.UNREADABLE
    store.slow = False
    return facts, now


def test_an_asset_never_believed_is_readable_again_at_its_first_good_read(tmp_path, monkeypatch):
    """BB-120: on a 1.9.1 VM six assets that had never been believed kept "unreadable" through good
    reads, because the pending branch never cleared it, and lookups stayed degraded for 21 h."""
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    monkeypatch.setattr(asset_integrity, "PAUSE_SECONDS", 0.0)
    store = _Store()
    facts, now = _unreadable(store, {ASSET: AssetFacts(counts={"npm": 1})}, 1000.0)
    facts = asset_integrity.recheck(store, facts, [ASSET], now=now)
    assert ASSET not in asset_integrity.changed_assets(facts, [ASSET]), "a good read left it unreadable"
    assert facts[ASSET].pending and not facts[ASSET].fingerprint, "it goes back to waiting for a second equal read"


def test_an_unreadable_asset_is_read_again_at_the_next_refresh(believed):
    """Not believed while it can not be read, so it is asked at every refresh, never after a day's back-off."""
    store, facts = believed
    facts, now = _unreadable(store, facts, 3000.0)
    next_refresh = now - asset_integrity.BACKOFF_MAX_SECONDS - 1 + 3600.0
    facts = asset_integrity.recheck(store, facts, [ASSET], now=next_refresh)
    assert ASSET not in asset_integrity.changed_assets(facts, [ASSET]), "the next refresh did not read it again"


def test_an_unreadable_asset_is_never_called_changed_and_asks_no_catch_up(believed):
    store, facts = believed
    facts, _now = _unreadable(store, facts, 3000.0)
    reason = asset_integrity.changed_reason(asset_integrity.changed_assets(facts, [ASSET]), facts)
    assert "could not be read in time" in reason and "changed in the local store" not in reason
    asked = []
    client = type("Node", (), {"subscribe_context_graph": lambda self, graph: asked.append(graph)})()
    store.slow = True
    asset_integrity.after_refresh(client, "g", store, facts, frozenset({ASSET}), frozenset(), 0.0)
    assert asked == [], "a read that was too slow asked the node to download the graph again"
