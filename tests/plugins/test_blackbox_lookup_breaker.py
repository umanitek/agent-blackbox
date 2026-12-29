"""A degraded store is probed, not waited on (2026-10-22, FIX-0161).

The live lookup used to ask the store on every tool call even while it was
degraded, paying the 2 s timeout per chunk, per category, for the whole time a
wedged Oxigraph took to recover. Now, while degraded, one lookup probes it at
most every RETRY_AFTER_SECONDS and the rest answer could-not-tell at once.
"""

from __future__ import annotations

import time
from types import SimpleNamespace

import pytest

from plugins.blackbox.kernel.store.client import StoreAnswer
from plugins.blackbox.ruleset.live import lookup as live_lookup
from plugins.blackbox.ruleset.live.health import LookupHealth


class _Store:
    def __init__(self, answers):
        self.answers = list(answers)
        self.asked = 0

    def select(self, sparql, *, timeout=None):
        self.asked += 1
        return self.answers.pop(0) if self.answers else StoreAnswer(None, "timeout")


def _lookup(tmp_path, store):
    scope = SimpleNamespace(ready=True, spellings=lambda eco, name: [name],
                            assertion_graphs=set(), suppressed_subjects=set(), store_url="", changed_assets=frozenset(), asset_facts={}, listing_problem="")
    return live_lookup.VerifiedLookup(scope, store, LookupHealth(tmp_path / "state.json"))


@pytest.fixture
def clock(monkeypatch):
    now = [1_000_000.0]
    monkeypatch.setattr(time, "time", lambda: now[0])
    return now


def test_while_degraded_the_store_is_not_asked_again_within_the_retry_window(tmp_path, clock):
    store = _Store([StoreAnswer(None, "timeout")])
    lookup = _lookup(tmp_path, store)

    first = lookup.dependencies([("npm", "left-pad", "1.0.0")])
    second = lookup.dependencies([("npm", "left-pad", "1.0.0")])

    assert first.outcome == live_lookup.COULD_NOT_TELL and store.asked == 1
    assert second.outcome == live_lookup.COULD_NOT_TELL and store.asked == 1
    assert "next probe" in second.reason


def test_after_the_window_one_probe_goes_out_and_a_good_answer_closes_the_breaker(tmp_path, clock):
    store = _Store([StoreAnswer(None, "timeout"), StoreAnswer([]), StoreAnswer([])])
    lookup = _lookup(tmp_path, store)
    lookup.dependencies([("npm", "a", "1")])
    clock[0] += live_lookup.RETRY_AFTER_SECONDS + 1

    probe = lookup.dependencies([("npm", "a", "1")])
    assert probe.outcome == live_lookup.CLEAN and store.asked == 2

    again = lookup.dependencies([("npm", "a", "1")])
    assert again.outcome == live_lookup.CLEAN and store.asked == 3   # healthy again: every call asks


def test_a_skipped_lookup_is_not_counted_as_a_failure(tmp_path, clock):
    """Skips never move the clock, or the breaker would never retry."""
    store = _Store([StoreAnswer(None, "timeout")])
    lookup = _lookup(tmp_path, store)
    lookup.iocs(["ioc:domain:example.test"])
    for _ in range(5):
        lookup.iocs(["ioc:domain:example.test"])

    assert lookup.health.read().failures == 1


def test_a_steady_ok_state_is_read_from_disk_once_per_process(tmp_path, monkeypatch):
    """When the file already said "ok", record(known=True) returned without keeping that state,
    so every later lookup in that agent process read the JSON file again — about four file reads
    per tool call on the hot path. The state read from the file is now kept."""
    path = tmp_path / "state.json"
    LookupHealth(path).record(True)          # another process wrote "ok"
    health = LookupHealth(path)
    reads = []
    real = LookupHealth._read_file
    monkeypatch.setattr(LookupHealth, "_read_file", lambda self: reads.append(1) or real(self))
    for _ in range(20):
        health.record(True)
        health.read()
    assert len(reads) == 1 and health.read().state == "ok"


# ------------------------------------------------ the store answers, some assets are not believed (BB-095)

MISSING = "264 verified asset(s) the node listed before are no longer in its list (…/212 and 263 more)"


def test_assets_missing_from_the_list_never_trip_the_breaker(tmp_path, clock):
    """BB-095: a list that lost assets raised the store's alarm on every lookup, and the breaker then
    skipped every lookup for 10 s after each one, so status read "verified checks PAUSED" over a store
    that answered. Every lookup now asks the store; each still could not tell, naming the missing assets."""
    store = _Store([StoreAnswer([]), StoreAnswer([]), StoreAnswer([])])
    lookup = _lookup(tmp_path, store)
    lookup.scope.listing_problem = MISSING
    answers = [lookup.dependencies([("npm", "a", "1")]) for _ in range(3)]
    assert store.asked == 3, "a lookup was skipped while the store answers"
    assert all(answer.outcome == live_lookup.COULD_NOT_TELL and answer.reason == MISSING for answer in answers)
    state = lookup.health.read()
    assert state.degraded and state.store_answers and MISSING in state.problem()


def test_a_store_that_stops_answering_under_a_lost_list_still_trips_the_breaker(tmp_path, clock):
    store = _Store([StoreAnswer([]), StoreAnswer(None, "timeout")])
    lookup = _lookup(tmp_path, store)
    lookup.scope.listing_problem = MISSING
    lookup.dependencies([("npm", "a", "1")])
    lookup.dependencies([("npm", "a", "1")])
    third = lookup.dependencies([("npm", "a", "1")])
    assert store.asked == 2 and third.outcome == live_lookup.COULD_NOT_TELL
    assert not lookup.health.read().store_answers


# ------------------------------------------------ the store re-measured on a beat (BB-098)
#
# 1.9.2 on the test VM: after the store restarted, lookups stayed "paused · graph down" (and the
# DEGRADED banner showed) for 6+ minutes, until a real verified lookup ran; one lookup flipped it
# live in about 12 s. Only an agent's action ever asked the store again (LES-166: a protection
# reported as paused is measured, not read back).

ASSET = "did:dkg:context-graph:0x" + "a" * 40 + "/g/_verifiable_memory/0x" + "b" * 40 + "/1"


def _scope(**fields):
    base = dict(ready=True, assertion_graphs={ASSET}, store_url="http://127.0.0.1:10080/query")
    return SimpleNamespace(**{**base, **fields})


def _paused(tmp_path, clock, *, store_answers=False):
    health = LookupHealth(tmp_path / "state.json")
    health.record(False, "timeout", store_answers=store_answers)
    clock[0] += live_lookup.RETRY_AFTER_SECONDS + 1
    return health


def test_a_store_back_after_a_blip_clears_the_paused_lookups_with_no_lookup(tmp_path, clock):
    health, store = _paused(tmp_path, clock), _Store([StoreAnswer([{"g": ASSET}])])
    assert live_lookup.remeasure(_scope(), store=store, health=health) is True
    assert store.asked == 1 and not health.read().degraded
    assert not LookupHealth(tmp_path / "state.json").read().degraded, "status and the dashboard read the file"


def test_a_probe_the_store_still_does_not_answer_keeps_it_paused_and_counts_the_try(tmp_path, clock):
    health, store = _paused(tmp_path, clock), _Store([StoreAnswer(None, "timeout")])
    assert live_lookup.remeasure(_scope(), store=store, health=health) is False
    assert health.read().degraded and health.read().failures == 2


def test_no_probe_inside_the_retry_window_or_while_the_store_answers(tmp_path, clock):
    store = _Store([])
    fresh = LookupHealth(tmp_path / "fresh.json")
    fresh.record(False, "timeout")
    assert live_lookup.remeasure(_scope(), store=store, health=fresh) is None, "the breaker's own window"
    distrusted = _paused(tmp_path, clock, store_answers=True)
    assert live_lookup.remeasure(_scope(), store=store, health=distrusted) is None, "BB-095: proofs end that one"
    healthy = LookupHealth(tmp_path / "ok.json")
    assert live_lookup.remeasure(_scope(), store=store, health=healthy) is None
    assert live_lookup.remeasure(_scope(ready=False), store=store, health=_paused(tmp_path, clock)) is None
    assert store.asked == 0


def test_the_pulse_beat_re_measures_paused_lookups(monkeypatch):
    from plugins.blackbox.kernel.config import BlackboxConfig
    from plugins.blackbox.ruleset import pulse_beat
    measured = []
    monkeypatch.setattr(pulse_beat.live, "remeasure", lambda scope, **_: measured.append(scope) or True)
    monkeypatch.setattr(pulse_beat, "DkgClient", SimpleNamespace(for_config=lambda _cfg: (_ for _ in ()).throw(RuntimeError("no node"))))
    pulse_beat._background_pulse(BlackboxConfig(context_graph_id="0x" + "a" * 40 + "/g"))
    assert len(measured) == 1, "the beat did not re-measure the paused lookups"


def test_a_second_blip_another_process_recorded_is_re_measured_too(tmp_path, clock):
    """Review of 982a1d205e: the dashboard's health kept the "ok" it recorded at the first recovery and never re-read
    the file, so a second pause (recorded by an agent's process) was never re-measured."""
    path = tmp_path / "state.json"
    dashboard = _paused(tmp_path, clock)
    assert live_lookup.remeasure(_scope(), store=_Store([StoreAnswer([{"g": ASSET}])]), health=dashboard) is True
    LookupHealth(path).record(False, "timeout")          # the store blips again, as an agent's lookup saw it
    clock[0] += live_lookup.RETRY_AFTER_SECONDS + 1
    assert live_lookup.remeasure(_scope(), store=_Store([StoreAnswer([{"g": ASSET}])]), health=dashboard) is True
    assert not LookupHealth(path).read().degraded, "the second pause stayed"


def test_a_store_that_answers_without_the_verified_assets_stays_paused(tmp_path, clock):
    """Review of 982a1d205e (LES-159): a store that came back empty answered the presence read with no rows, and the
    pause ended as healthy. Only the assets' presence proves the store holds the graph. An emptied store answers, so it
    is said as the assets-missing state a lookup records (BB-095), never as "store down"."""
    health = _paused(tmp_path, clock)
    assert live_lookup.remeasure(_scope(), store=_Store([StoreAnswer([])]), health=health) is False
    state = LookupHealth(tmp_path / "state.json").read()
    assert state.degraded and state.store_answers, "an emptied store was said as a store that does not answer"
    assert "gone from the local store" in state.reason


def _assets(count):
    return {f"{ASSET}-{n}" for n in range(count)}


class _Holding(_Store):
    """A store holding only *held* of the assets: answers the presence read with those it was asked about."""

    def __init__(self, held, extra=()):
        super().__init__([])
        self.held, self.extra, self.queries = set(held), list(extra), []

    def select(self, sparql, *, timeout=None):
        self.queries.append(sparql)
        return StoreAnswer([{"g": g} for g in sorted(self.held) if f"<{g}>" in sparql] + [{"g": g} for g in self.extra])


@pytest.mark.parametrize("holds", ["half", "another graph", "all"])
def test_the_re_measure_ends_a_pause_only_when_every_asset_it_asked_is_there(tmp_path, clock, holds):
    """Review: the probe asked one asset and took any row as presence. It asks several (the lookups' witnesses) and
    every one asked must come back: a store holding some of them, or answering rows for another graph, stays paused,
    said as assets missing (the store answered)."""
    graphs = sorted(_assets(40))
    held = {"half": graphs[:20], "another graph": [], "all": graphs}[holds]
    store, health = _Holding(held, extra=["urn:other:graph"]), _paused(tmp_path, clock)
    ended = live_lookup.remeasure(_scope(assertion_graphs=set(graphs)), store=store, health=health)
    assert sum(f"<{g}>" in store.queries[0] for g in graphs) > 1, "the probe asked only one asset"
    state = LookupHealth(tmp_path / "state.json").read()
    if holds == "all":
        assert ended is True and not state.degraded
    else:
        assert ended is False and state.degraded and state.store_answers, f"a store holding {holds} ended the pause"


def test_a_lookup_failure_recorded_while_the_probe_waits_is_not_overwritten(tmp_path, clock):
    """Review: the probe waits up to 5 s outside the lock; an agent's lookup that failed meanwhile was overwritten by
    the probe's older "the store answers"."""
    path = tmp_path / "state.json"
    health = _paused(tmp_path, clock)

    class _AgentFailsMeanwhile(_Holding):
        def select(self, sparql, *, timeout=None):
            clock[0] += 1
            LookupHealth(path).record(False, "an agent's lookup timed out")   # another process, during the probe
            return super().select(sparql, timeout=timeout)

    live_lookup.remeasure(_scope(), store=_AgentFailsMeanwhile({ASSET}), health=health)
    assert health.read().degraded, "the probe's older answer ended a pause a newer lookup recorded"
    assert LookupHealth(path).read().degraded


@pytest.mark.parametrize("damage", ["missing", "corrupt"])
def test_a_paused_process_stays_paused_when_the_shared_file_cannot_be_read(tmp_path, clock, damage):
    """Review of the reload (fail open): a missing or unreadable state file read as "unknown" and replaced this
    process's pause, so status said nothing was wrong until the next failed lookup. Only a state the file proves
    replaces this process's view; and a store that does not answer the re-measure keeps it paused."""
    path = tmp_path / "state.json"
    health = _paused(tmp_path, clock)
    if damage == "missing":
        path.unlink()
    else:
        path.write_text("{not json", encoding="utf-8")
    assert health.reload().degraded, f"a {damage} file ended the pause"
    assert health.read().degraded
    assert live_lookup.remeasure(_scope(), store=_Store([StoreAnswer(None, "timeout")]), health=health) is False
    assert health.read().degraded
