"""The first sync says what it is doing, and only a stuck one raises the alarm (2026-10-22).

Founder, on a fresh node: a red "UNPROTECTED … run blackbox sync --wait" over a sync that
was already running, and a card at 0 / 565 with nothing moving, read as broken. The meter
now names the step (:func:`sync_phase`), :class:`SyncProgressWatch` tells "moving" from
"stalled", and the empty-ruleset health item is INFO while the first sync moves.

While the verified lookups answer live, a compile count from an older full read is shown with its
date, never as a percentage of the node's newer total and never as a stall (owner's report, 2026-12-22).
"""

from __future__ import annotations

import dataclasses
import time
from datetime import UTC, datetime

import pytest

from plugins.blackbox.dashboard import sync_meter
from plugins.blackbox.sync import meter as the_meter
from plugins.blackbox.sync.meter import (
    STALL_SECONDS,
    SyncMeter,
    SyncProgressWatch,
    sync_phase,
)
from plugins.blackbox import ruleset
from plugins.blackbox.kernel import health
from plugins.blackbox.kernel.health.inputs import HealthInputs


def _meter(state="syncing", graph=565, downloaded=0, compiled=None):
    return SyncMeter(state=state, graph_assets=graph, downloaded_assets=downloaded, downloaded_triples=0,
                     compiled_assets=compiled, verified_rules=0, percent_downloaded=0.0, percent_compiled=0.0,
                     checked_at="")


@pytest.mark.parametrize(("meter", "stalled", "phase"), [
    (_meter(graph=None), False, "finding"),
    (_meter(downloaded=0), False, "queued"),
    (_meter(downloaded=120), False, "downloading"),
    (_meter(downloaded=565, compiled=300), False, "compiling"),
    (_meter(state="synced", downloaded=565, compiled=565), False, "synced"),
    (_meter(state="unavailable", downloaded=None), False, ""),
    (_meter(downloaded=120), True, "stalled"),
])
def test_the_phase_names_the_step(meter, stalled, phase):
    assert sync_phase(meter, stalled)[0] == phase


def test_the_queued_step_says_it_can_take_minutes():
    text = sync_phase(_meter(downloaded=0), False)[1]
    assert "565" in text and "several minutes" in text


class _Clock:
    def __init__(self):
        self.now = 1_000.0

    def __call__(self):
        return self.now


def test_a_sync_whose_counts_move_is_running_and_one_that_stops_moving_is_stalled():
    clock = _Clock()
    watch = SyncProgressWatch(clock=clock)
    first = watch.observe(_meter(downloaded=0))
    assert (first.running_since, first.stalled, watch.first_sync()) == (1_000.0, False, "running")
    clock.now += STALL_SECONDS - 1
    assert not watch.observe(_meter(downloaded=0)).stalled          # the long queued wait is not a stall yet
    clock.now += 2
    assert watch.observe(_meter(downloaded=0)).stalled and watch.first_sync() == "stalled"
    clock.now += 10
    moved = watch.observe(_meter(downloaded=1))                     # one asset arrives: moving again
    assert not moved.stalled and moved.last_progress == clock.now and moved.running_since == 1_000.0


def test_a_node_that_does_not_answer_is_never_called_stalled():
    clock = _Clock()
    watch = SyncProgressWatch(clock=clock)
    watch.observe(_meter(downloaded=5))
    clock.now += STALL_SECONDS * 3
    assert not watch.observe(_meter(state="unavailable", downloaded=None)).stalled


def test_a_finished_sync_resets_the_watch():
    watch = SyncProgressWatch(clock=_Clock())
    watch.observe(_meter(downloaded=5))
    done = watch.observe(_meter(state="synced", downloaded=565, compiled=565))
    assert (done.running_since, watch.first_sync()) == (None, "")


@pytest.mark.parametrize(("first_sync", "klass", "words"), [
    ("running", health.HealthClass.INFO, "Setting up"),
    ("stalled", health.HealthClass.ACTION, "stopped making progress"),
    ("", health.HealthClass.ACTION, "the threat ruleset is empty"),
])
def test_the_empty_ruleset_item_follows_the_first_sync(first_sync, klass, words):
    inputs = dataclasses.replace(HealthInputs(node_reachable=True, ruleset_age_s=10.0, sync_interval_s=3600.0,
                                              rule_count=0), first_sync=first_sync)
    (item,) = [i for i in health.operator_health(inputs) if "ruleset" in i.message or "threat graph" in i.message]
    assert item.klass is klass and words in item.message


def test_the_meter_route_carries_the_phase(monkeypatch):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    monkeypatch.setattr(the_meter, "WATCH", SyncProgressWatch(clock=_Clock()))
    monkeypatch.setattr(the_meter, "read_sync_meter", lambda cfg, **kwargs: _meter(downloaded=0))
    app = FastAPI()
    sync_meter.register_sync_meter_routes(app, load_config=lambda: object(), node_reachable=lambda cfg: True,
                                          verified_rules=lambda cfg: 0)
    body = TestClient(app).get("/api/verified-sync").json()
    assert body["phase"] == "queued" and body["running_since"] == 1_000.0 and "lining up" in body["phase_text"]


def test_a_dashboard_restart_keeps_the_running_time(tmp_path):
    """Bench 2026-10-22: after a dashboard restart the line said "running 1 min" over a
    sync that had run for half an hour. The times are remembered in the Blackbox home."""
    clock, store = _Clock(), tmp_path / "sync_progress.json"
    SyncProgressWatch(clock=clock, store=lambda: store).observe(_meter(downloaded=5))
    clock.now += 1_800
    restarted = SyncProgressWatch(clock=clock, store=lambda: store).observe(_meter(downloaded=5))
    assert restarted.running_since == 1_000.0 and restarted.last_progress == 1_000.0
    SyncProgressWatch(clock=clock, store=lambda: store).observe(_meter(state="synced", downloaded=565, compiled=565))
    assert not store.exists()                                        # a finished sync forgets


def test_an_unreadable_memory_only_restarts_the_count(tmp_path):
    store = tmp_path / "sync_progress.json"
    store.write_text("not json", encoding="utf-8")
    assert SyncProgressWatch(clock=_Clock(), store=lambda: store).observe(_meter(downloaded=5)).running_since == 1_000.0


# --- a compile count from an older full read, while the verified lookups answer live -------------
# The verified compile record (ruleset ``progress.json``) is rewritten only when a FULL verified read
# finishes. On the owner's machine it said 281 of 281 (days old) while the node listed 2,815, and the
# meter read "compiling 281 of 2,815", 10%, then "stalled" — over lookups that answered live.

_HELD, _COMPILED = 2_815, 281
_VM_GRAPH = "0x37b1Fdfd134e2b17583bCBdD3034F91504cD9C70/agent-blackbox-vm"
_LIVE = {"state": "live", "label": "Live from graph", "text": "Verified checks are answered live from the graph on this node."}
_PAUSED = {"state": "paused", "label": "Checks paused · graph down", "text": "Graph store down."}


def _older_read_route(monkeypatch, tmp_path, lookups):
    """The real meter route (no cache) over a node holding 2,815 verified assets with nothing left to fetch, a
    compile record of 281 of 281 from two days before the watch's clock, and *lookups* as the lookup state."""
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    from plugins.blackbox import ruleset
    from plugins.blackbox.sync.meter import download_counts

    clock = _Clock()
    clock.now = time.time()
    read_at = clock.now - 2 * 86_400
    stamp = time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(clock.now))
    (tmp_path / "daemon.log").write_text(
        f"{stamp} system 7a27ac23 [DKGAgent] VM reconcile pass timing for \"{_VM_GRAPH}\": source=periodic "
        "gapSincePreviousPassMs=50697 scanMs=1603 recoverMs=65128 totalMs=66818 processed=10 reconciled=2 "
        "pending=0 continue=1\n", encoding="utf-8")
    monkeypatch.setattr(the_meter, "CACHE_SECONDS", 0.0)
    monkeypatch.setattr(download_counts, "REFRESH_SECONDS", 0.0)
    monkeypatch.setattr(the_meter, "WATCH", SyncProgressWatch(clock=clock))
    monkeypatch.setattr(ruleset, "verified_download_totals",
                        lambda client, graph, timeout=None: ruleset.DownloadTotals(assets=_HELD, triples=1))
    monkeypatch.setattr(ruleset, "verified_progress", lambda graph: {
        "context_graph_id": graph, "assets_total": _COMPILED, "assets_compiled": _COMPILED, "at": read_at})
    monkeypatch.setattr(the_meter, "lookup_status", lambda *args, **kwargs: dict(lookups))
    cfg = type("Cfg", (), {"context_graph_id": _VM_GRAPH, "dkg_url": "http://127.0.0.1:1", "dkg_home": str(tmp_path)})()
    app = FastAPI()
    sync_meter.register_sync_meter_routes(app, load_config=lambda: cfg, node_reachable=lambda c: True,
                                          verified_rules=lambda c: 0,
                                          count_reader=the_meter.DownloadCountReader(start=lambda work: work()))
    return TestClient(app), clock, read_at


def test_live_lookups_show_an_older_full_reads_count_with_its_date_never_stalled(monkeypatch, tmp_path):
    client, clock, read_at = _older_read_route(monkeypatch, tmp_path, _LIVE)
    client.get("/api/verified-sync")
    clock.now += STALL_SECONDS + 60
    body = client.get("/api/verified-sync").json()

    day = datetime.fromtimestamp(read_at, UTC)
    assert body["phase"] != "stalled" and the_meter.WATCH.first_sync() != "stalled"
    assert "281 of 2,815" in body["phase_text"] and f"last full read {day:%b} {day.day}" in body["phase_text"]
    assert "%" not in body["phase_text"] and body["percent_compiled"] is None


def test_without_live_lookups_the_same_unmoving_count_is_still_a_stall(monkeypatch, tmp_path):
    client, clock, _ = _older_read_route(monkeypatch, tmp_path, _PAUSED)
    client.get("/api/verified-sync")
    clock.now += STALL_SECONDS + 60
    body = client.get("/api/verified-sync").json()

    assert body["phase"] == "stalled" and the_meter.WATCH.first_sync() == "stalled"


# Review of 6cfc8bf401: a read from another year was named without its year, a date in the future read as an ordinary
# one, and a corrupt record time ("at": NaN or 1e20) raised out of the meter and status. Pure: a fixed NOW is handed in.
NOW = datetime(2026, 12, 22, 12, tzinfo=UTC).timestamp()


@pytest.mark.parametrize("read_at, words", [
    (datetime(2026, 12, 20, tzinfo=UTC).timestamp(), "281 of 2,815 assets, last full read Dec 20"),
    (datetime(2025, 12, 20, tzinfo=UTC).timestamp(), "281 of 2,815 assets, last full read Dec 20 2025"),
    (datetime(2027, 1, 5, tzinfo=UTC).timestamp(), "281 of 2,815 assets, from a full read dated Jan 5 2027, in the future"),
    (float("nan"), "281 of 2,815 assets, from an older full read"),
    (float("inf"), "281 of 2,815 assets, from an older full read"),
    (1e20, "281 of 2,815 assets, from an older full read"),
    (-5.0, "281 of 2,815 assets, from an older full read"),
    (True, "281 of 2,815 assets, from an older full read"),   # a bool is an int to Python, never a date
])
def test_an_older_full_reads_date_says_its_year_flags_the_future_and_never_raises(read_at, words):
    assert ruleset.verified_older_full_read(281, 2815, read_at, lookups_live=True, now=NOW) == words
