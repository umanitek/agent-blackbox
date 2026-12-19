"""The dashboard polls one cached node count many times: it is ONE reading (BB-034).

``read_sync_meter`` runs about every 10 s and ``DownloadCountReader`` serves the same count until
it reads the node again, so one low count after a store restart reached ``first_load.note`` 6 to
18 times and the second poll demoted "loaded" (FIX-0800's two readings, defeated). The reviewer's
red test, kept as written in substance: one low count polled twice keeps "loaded".
"""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from plugins.blackbox import ruleset
from plugins.blackbox.dashboard import sync_meter
from plugins.blackbox.dashboard.sync_meter.download_counts import DownloadCountReader
from plugins.blackbox.kernel import store
from plugins.blackbox.ruleset.live import first_load

GRAPH = "0x00000000000000000000000000000000000000aa/blackbox-threats"


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    (tmp_path / "bb").mkdir()
    return tmp_path / "bb"


def test_one_low_count_read_once_but_polled_twice_keeps_loaded(home, monkeypatch):
    (home / "auth.token").write_text("this-node\n", encoding="utf-8")
    node = store.node_identity(home)
    first_load.note(GRAPH, pending=0, held=2815, node=node, now=1_000.0)
    monkeypatch.setattr(ruleset, "verified_progress", lambda cg: None)
    monkeypatch.setattr(sync_meter, "read_recovery_backlog", lambda dkg_home, cg: None)
    monkeypatch.setattr(ruleset, "peek", lambda cfg=None: SimpleNamespace(
        verified_scope=SimpleNamespace(ready=True, fallback="off")))
    clock = [5_000.0]
    counts = DownloadCountReader(clock=lambda: clock[0], start=lambda work: work(),
                                 read=lambda cfg: ruleset.DownloadTotals(assets=0, triples=0))  # the store reopening
    cfg = SimpleNamespace(context_graph_id=GRAPH, dkg_url="http://127.0.0.1:9320", dkg_home=str(home))
    sync_meter.read_sync_meter(cfg, node_reachable=True, verified_rules=5000, counts=counts)  # the one low read
    clock[0] += sync_meter.CACHE_SECONDS                                                       # next poll, same count
    sync_meter.read_sync_meter(cfg, node_reachable=True, verified_rules=5000, counts=counts)
    assert not first_load.still_loading(GRAPH), "ONE node reading was counted twice and demoted 'loaded'"


def test_the_same_count_seen_again_is_not_a_second_reading_but_a_new_count_is(home):
    first_load.note(GRAPH, pending=0, held=2815, node="node-a", now=1_000.0)
    for poll in range(5):   # one count read at 2_000, polled five times
        assert first_load.note(GRAPH, pending=None, held=0, node="node-a", read_at=2_000.0,
                               now=2_000.0 + 10 * poll) == first_load.LOADED
    # the node read again and still low: the second reading in a row demotes
    assert first_load.note(GRAPH, pending=None, held=3, node="node-a", read_at=2_060.0,
                           now=2_060.0) == first_load.LOADING
