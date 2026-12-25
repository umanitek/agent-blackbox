"""The local graph's rule counts say how many community rules it holds, never a constant 0.

``sync.background.ruleset_sync_counts`` gave ``"community": 0`` whatever the ruleset held (moved as is from the
dashboard, where it fed only a log line), and ``sync.threat_status`` handed it on as ``community_rules``: v1's
``threats.status`` and both clients read 0 on every real engine. Contracts, through the real engine path (the v1
route, ``sync.threat_status``, a compiled ``Ruleset``):
- ``community_rules`` is the community tier's size, the number the community page (``community_threats``) and the
  sync meter's community tier show; ``verified_rules`` is unchanged by it;
- the sync's own result (``sync.run_once``'s counts, the dashboard's sync log) carries the same number.
- ``last_sync`` is when the last FINISHED sync ended: a later run that has not finished (failed, running,
  partial) keeps it, and says so in ``state`` (the latest run's own field); a new finished sync moves it; None until
  one finishes.
Red on f42c982d98 (the counts) and on bcc211f8da (last_sync).
"""

from __future__ import annotations

import time

import pytest
from _blackbox_loader import load_blackbox
from _v1_app import as_plain_program, build_v1


def _ruleset():
    """A compiled ruleset: two verified IOCs, and three community reports (one also materialised as an IOC)."""
    compiler = load_blackbox("ruleset.compiler")
    now = time.time()
    community = {f"ioc:domain:c{n}.example": {"identifier": f"ioc:domain:c{n}.example", "reporterCount": 1,
                                              "firstSeen": now - 60, "lastSeen": now - 30} for n in range(3)}
    ioc = {f"ioc:domain:v{n}.example": {"identifier": f"ioc:domain:v{n}.example", "source": "public"} for n in range(2)}
    ioc["ioc:domain:c0.example"] = {"identifier": "ioc:domain:c0.example", "source": "community"}
    return compiler.Ruleset(ioc=ioc, community=community, synced_at=now - 120)


@pytest.fixture()
def v1(tmp_path, monkeypatch):
    built = build_v1(tmp_path, monkeypatch)
    rs = _ruleset()
    monkeypatch.setattr(load_blackbox("ruleset"), "peek", lambda cfg=None: rs)
    return built, rs


def test_the_threat_status_counts_the_community_rules_the_graph_holds(v1):
    built, rs = v1
    as_plain_program(built)
    answer = built.client.get("/api/v1/threats").json()
    assert answer["verified_rules"] == 2
    assert answer["community_rules"] == len(rs.community) == 3, "threats.status says 0 community rules"
    meter = load_blackbox("sync").meter.graph_progress(built.app.state.wiring.config(), rs, rs.counts(), {"node_reachable": True},
                                                       still_arriving=lambda: False)
    assert meter["community"] == answer["community_rules"], "two numbers for one tier"


def test_the_sync_result_carries_the_same_community_count(v1):
    _built, rs = v1
    counts = load_blackbox("sync").ruleset_sync_counts(rs)
    assert counts["community"] == 3 and counts["public"] == 2


# -- last_sync: the last FINISHED sync, kept across a later run that has not finished -------------------------
class _Clock:
    def __init__(self):
        self.at = 1_000_000.0

    def __call__(self):
        return self.at


def _write(clock, status, graph, at):
    clock.at = at
    load_blackbox("sync").state.write(status, context_graph_id=graph)


@pytest.mark.parametrize(("later", "state"), [("failed", "unavailable"), ("running", "syncing"), ("partial", "behind")])
def test_a_later_sync_that_did_not_finish_keeps_the_last_finished_ones_time(v1, monkeypatch, later, state):
    built, _rs = v1
    clock = _Clock()
    monkeypatch.setattr(load_blackbox("sync").state.time, "time", clock)
    graph = built.app.state.wiring.config().context_graph_id
    _write(clock, "done", graph, 1_000.0)
    _write(clock, "running", graph, 2_000.0)
    _write(clock, later, graph, 3_000.0)
    as_plain_program(built)
    answer = built.client.get("/api/v1/threats").json()
    assert answer["state"] == state, "the latest run's state is its own field"
    assert answer["last_sync"] == 1_000.0, "a later sync that did not finish hid the last finished one"


def test_a_new_finished_sync_moves_last_sync_and_none_finished_is_null(v1, monkeypatch):
    built, _rs = v1
    clock = _Clock()
    sync = load_blackbox("sync")
    monkeypatch.setattr(sync.state.time, "time", clock)
    graph = built.app.state.wiring.config().context_graph_id
    cfg = built.app.state.wiring.config()
    _write(clock, "running", graph, 500.0)
    _write(clock, "failed", graph, 600.0)
    assert sync.threat_status(cfg, load_blackbox("ruleset")).last_sync is None, "no sync has finished yet"
    _write(clock, "done", graph, 1_000.0)
    _write(clock, "failed", graph, 2_000.0)
    _write(clock, "done", graph, 3_000.0)
    assert sync.threat_status(cfg, load_blackbox("ruleset")).last_sync == 3_000.0


def test_the_graph_is_never_synced_while_its_first_download_is_still_arriving(v1, monkeypatch):
    """LES-159 (BB-PENDING-702925): a finished sync record is not "synced" while the node's first download is still
    arriving (first_load), since a value it has no row for yet was not checked; once the first load is done, it is."""
    built, _rs = v1
    sync, first_load = load_blackbox("sync"), load_blackbox("ruleset.live.first_load")
    clock = _Clock()
    monkeypatch.setattr(sync.state.time, "time", clock)
    graph = built.app.state.wiring.config().context_graph_id
    _write(clock, "done", graph, 1_000.0)
    first_load.note(graph, pending=2_739, held=76)
    as_plain_program(built)
    assert built.client.get("/api/v1/threats").json()["state"] == "syncing", "synced while the first download arrives"
    first_load.note(graph, pending=0, held=2_815)
    assert built.client.get("/api/v1/threats").json()["state"] == "synced"
