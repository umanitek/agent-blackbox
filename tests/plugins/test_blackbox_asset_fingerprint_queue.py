"""The fingerprint round reaches the assets that are not believed, on a store as slow as a real one (BB-120).

Measured on the 1.9.1 test VM (misc/dkg-issues/2026_12_22_bb120_fingerprint_read_timing.md): one
asset's cold fingerprint read takes 1.3–1.6 s, so a 20-asset batch needs ~25–32 s against the 20 s
query limit. Every batch timed out and marked all 20 "timed out once"; 2,755 assets then queued to be
asked alone, oldest first, in a 60 s budget per refresh, and the 9 unreadable sat at queue places
738–2,656 — 15 hours to 2 days away, the lookup card DEGRADED all that time.

Contract: (A) the not-believed assets are asked first every round; (B) a query names at most
:data:`asset_integrity.BATCH_TRIPLES` saved triples (an asset of unknown size counted as
:data:`asset_integrity.UNKNOWN_TRIPLES`), under the same 20 s limit, which is never raised (a timed-out
query keeps running in the store); (C) a batch that times out is split and its halves asked again in
the same round, so no asset is marked for a batch's slowness. Red on a13879ff0b.

The store is a model of the measured one: each asset costs its cold read time on a clock the round's
budget reads, and a query whose cost passes its timeout answers "timeout" after the timeout.
"""

from __future__ import annotations

import re
from dataclasses import replace
from types import SimpleNamespace

import pytest

from plugins.blackbox.kernel.store import StoreAnswer, StoreClient
from plugins.blackbox.ruleset.live import asset_integrity
from plugins.blackbox.ruleset.live.asset_facts import AssetFacts

COLD_READ_SECONDS = 1.4          # one 10,000-triple asset's fingerprint, cold (measured 1.27 s and 1.64 s)
COUNT_SECONDS = 0.02             # one asset's triple count (measured)
TRIPLES = 10_000                 # a typical verified asset (measured)
NOW = 1_000_000.0
FINGERPRINT = f"{TRIPLES}:1:2:3:4"


class _Clock:
    """The round's monotonic clock: a store query moves it by what the query cost."""

    def __init__(self) -> None:
        self.at = 0.0

    def monotonic(self) -> float:
        return self.at

    def sleep(self, seconds: float) -> None:
        self.at += seconds

    def time(self) -> float:
        return NOW


class _MeasuredStore(StoreClient):
    """Answers the count and fingerprint queries for the graphs a query's VALUES names (each holds
    *sizes* triples, :data:`TRIPLES` unless named), at the cost measured on the VM; more than
    *busy_over* assets in one fingerprint query time out whatever they cost."""

    def __init__(self, clock: _Clock, *, busy_over: int = 10**9, sizes: dict | None = None) -> None:
        super().__init__("http://127.0.0.1:7878/query")
        self.clock, self.busy_over, self.sizes = clock, busy_over, sizes or {}
        self.fingerprints: list[list[str]] = []
        self.timeouts: list[float] = []

    def select(self, sparql: str, *, timeout=None) -> StoreAnswer:
        graphs = re.findall(r"<([^>]+)>", sparql.split("VALUES", 1)[1].split("}", 1)[0])
        self.timeouts.append(timeout)
        hashed = "MD5(" in sparql
        size = {g: self.sizes.get(g, TRIPLES) for g in graphs}
        cost = sum(size.values()) / TRIPLES * COLD_READ_SECONDS if hashed else len(graphs) * COUNT_SECONDS
        if hashed:
            self.fingerprints.append(graphs)
        if cost > timeout or (hashed and len(graphs) > self.busy_over):
            self.clock.at += timeout
            return StoreAnswer(None, "timeout")
        self.clock.at += cost
        if hashed:
            return StoreAnswer([{"g": g, "n": str(size[g]), "s0": "1", "s1": "2", "s2": "3", "s3": "4"} for g in graphs])
        return StoreAnswer([{"g": g, "n": str(size[g])} for g in graphs])


@pytest.fixture
def clock(monkeypatch, tmp_path):
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    (tmp_path / "bb").mkdir()
    fake = _Clock()
    monkeypatch.setattr(asset_integrity, "time", SimpleNamespace(monotonic=fake.monotonic, sleep=fake.sleep, time=fake.time))
    return fake


def _believed(checked_at: float, **fields) -> AssetFacts:
    return replace(AssetFacts(counts={"npm": 1}), fingerprint=FINGERPRINT, checked_at=checked_at, **fields)


def _the_vm() -> tuple[dict[str, AssetFacts], list[str]]:
    """The VM's saved state: 60 assets never slow, 2,746 marked "timed out once" by a batch, and 9
    unreadable, due, read most recently (a timed-out read stamps checked_at), so last in age order."""
    facts: dict[str, AssetFacts] = {}
    for index in range(60):
        facts[f"urn:asset:plain:{index}"] = _believed(NOW - 7200 + index)
    for index in range(2_746):
        facts[f"urn:asset:once:{index}"] = _believed(NOW - 5000 + index, check_failures=1)
    unreadable = [f"urn:asset:unreadable:{index}" for index in range(9)]
    for index, graph in enumerate(unreadable):
        facts[graph] = _believed(NOW - 900 + index, changed=asset_integrity.UNREADABLE, check_failures=2,
                                 retry_at=NOW - 1)
    return facts, unreadable


def test_the_unreadable_assets_are_read_in_the_first_round(clock):
    """(A): on the VM's state one refresh reads all 9 unreadable assets, and the card clears."""
    facts, unreadable = _the_vm()
    after = asset_integrity.recheck(_MeasuredStore(clock), facts, list(facts), now=NOW)
    still = asset_integrity.changed_assets(after, unreadable)
    assert still == frozenset(), f"{len(still)} of 9 unreadable assets wait for a later round"


def test_no_query_names_more_than_a_batch_of_triples_and_none_times_out(clock):
    """(B): batches sized so a cold store answers them inside the unchanged 20 s limit."""
    facts, _unreadable = _the_vm()
    store = _MeasuredStore(clock)
    asset_integrity.recheck(store, facts, list(facts), now=NOW)
    assert store.fingerprints, "nothing was read"
    assert max(len(asked) * TRIPLES for asked in store.fingerprints) <= asset_integrity.BATCH_TRIPLES
    assert set(store.timeouts) == {20.0}, "the query limit is 20 s, never raised"
    assert all(len(asked) * COLD_READ_SECONDS <= 20.0 for asked in store.fingerprints)


def test_an_asset_of_unknown_size_counts_as_a_typical_one_and_a_large_one_goes_alone(clock):
    big = {f"urn:asset:big:{index}": replace(_believed(NOW - 100 + index), fingerprint="45000:1:2:3:4") for index in range(3)}
    new = {f"urn:asset:new:{index}": replace(AssetFacts(counts={"npm": 1}), checked_at=NOW - 50 + index) for index in range(12)}
    store = _MeasuredStore(clock, sizes={graph: 45_000 for graph in big})
    asset_integrity.recheck(store, {**big, **new}, [*big, *new], now=NOW)
    sizes = {graph: 45_000 if graph in big else asset_integrity.UNKNOWN_TRIPLES for graph in [*big, *new]}
    assert all(sum(sizes[g] for g in asked) <= asset_integrity.BATCH_TRIPLES or len(asked) == 1 for asked in store.fingerprints)
    assert [asked for asked in store.fingerprints if set(asked) & set(big)] == [[graph] for graph in big]


def test_a_batch_that_timed_out_is_split_and_read_in_the_same_round(clock):
    """(C): a busy store times out any query naming more than two assets; its halves are asked
    again at once, every asset is read this round and none is marked for the batch's slowness."""
    facts = {f"urn:asset:{index}": _believed(NOW - 100 + index) for index in range(5)}   # one batch
    after = asset_integrity.recheck(_MeasuredStore(clock, busy_over=2), facts, list(facts), now=NOW)
    assert all(fact.checked_at == NOW and fact.check_failures == 0 for fact in after.values())


def test_an_asset_only_a_batch_marked_is_batched_again(clock):
    """The VM's 2,746 assets marked by a batch's timeout (never slow on their own) go back into
    batches; one that timed out on its own (it has a retry time) is still asked alone."""
    marked = {f"urn:asset:once:{index}": _believed(NOW - 100 + index, check_failures=1) for index in range(10)}
    slow = {"urn:asset:slow": _believed(NOW - 200, check_failures=1, retry_at=NOW - 1)}
    store = _MeasuredStore(clock)
    after = asset_integrity.recheck(store, {**marked, **slow}, [*marked, *slow], now=NOW)
    assert max(len(asked) for asked in store.fingerprints) > 1
    assert ["urn:asset:slow"] in store.fingerprints
    assert all(after[graph].check_failures == 0 for graph in marked)
