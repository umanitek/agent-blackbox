"""A verified-graph sync that is still loading is not cut off, and one that stopped unfinished is
said by health (FIX-0603, BB-LINUX-041).

Fresh Linux machine (4 CPUs): the first sync outlasted its fixed hour while the graph was still
arriving (rules growing), the CLI gave up at exactly 3600 s, the retry failed, and `blackbox
status` still said "ok - nothing to do". The snapshot wait now goes on while the job moves, and
health names a sync that ended unfinished.
"""

from __future__ import annotations

import argparse

import pytest
from _blackbox_loader import load_blackbox

config = load_blackbox("kernel.config")
settings = load_blackbox("kernel.snapshot_config")
core = load_blackbox("sync.core_snapshot")
state = load_blackbox("sync.state")
health = load_blackbox("kernel.health")


class _Clock:
    def __init__(self):
        self.now = 1000.0

    def monotonic(self):
        return self.now

    def sleep(self, seconds):
        self.now += 60.0          # each poll is a minute apart: a long load in a few steps


class _Node:
    """A snapshot job that keeps moving for *moves* polls, then completes (or stalls)."""

    def __init__(self, moves: int, *, then: str = "complete"):
        self.moves, self.then, self.polls, self.request = moves, then, 0, None

    def request_(self, method, path, body=None, timeout=15):
        if method == "POST":
            self.request = body
            return {"id": "owned", "state": "running", "request": body}
        if self.request is None:
            return {"state": "idle"}
        self.polls += 1
        if self.polls <= self.moves or self.then == "stall":
            return {"id": "owned", "state": "running", "request": self.request,
                    "progress": {"committed": min(self.polls, self.moves)}}
        return {"id": "owned", "state": "complete", "request": self.request,
                "result": {"mode": self.request["mode"], "current": True, "completeAsOfSnapshot": True,
                           "assets": 12, "committed": 12}}


@pytest.fixture
def run(tmp_path, monkeypatch):
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path))
    clock = _Clock()
    monkeypatch.setattr(core.time, "monotonic", clock.monotonic)
    monkeypatch.setattr(core.time, "sleep", clock.sleep)
    monkeypatch.setattr(core, "_read_rules", lambda progress, complete: setattr(progress, "usable", 5))
    cfg = config.BlackboxConfig(detection_backend="dkg", dkg_home=str(tmp_path), context_graph_id="g",
                                snapshot_sync=settings.SnapshotSyncConfig("1", ("configured-core",), "core-cache"))

    def go(node: _Node, timeout: int = 600) -> tuple[int, float]:
        client = type("Client", (), {"request": lambda self, *a, **k: node.request_(*a, **k)})()
        started = clock.now
        code = core.run(client, cfg, argparse.Namespace(wait=True, timeout=timeout, require_rules=True))
        return code, clock.now - started
    return go


def test_a_load_still_moving_past_the_timeout_is_watched_to_the_end(run):
    code, took = run(_Node(moves=30), timeout=600)          # 30 min of progress against a 10 min budget
    assert code == 0 and took > 600
    assert state.unfinished_reason("g") == ""


def test_a_load_that_stops_moving_ends_after_the_stall_window_and_health_says_so(run):
    code, took = run(_Node(moves=3, then="stall"), timeout=600)
    assert code == 2 and took < 600 + core.STALL_SECONDS + 120
    reason = state.unfinished_reason("g")
    assert reason
    items = health.operator_health(health.HealthInputs(node_reachable=True, ruleset_age_s=60.0, sync_interval_s=300.0,
                                                       rule_count=10, graph_sync_problem=reason))
    assert [item.klass for item in items if "did not finish" in item.message] == [health.HealthClass.ACTION]


def test_a_failed_sync_is_said_and_one_still_loading_its_first_rules_is_left_to_the_setup_note(tmp_path, monkeypatch):
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path))
    state.write("failed", context_graph_id="g", phase="snapshot-recovery-unavailable", error="SNAPSHOT_RECOVERY_FAILED")
    assert "SNAPSHOT_RECOVERY_FAILED" in state.unfinished_reason("g")
    assert state.unfinished_reason("other-graph") == ""
    base = dict(node_reachable=True, ruleset_age_s=60.0, sync_interval_s=300.0, rule_count=0,
                graph_sync_problem="SNAPSHOT_RECOVERY_FAILED")
    loading = health.operator_health(health.HealthInputs(**base, first_sync="running"))
    assert not [item for item in loading if "did not finish" in item.message]
    state.write("partial", context_graph_id="g", phase="verified-rules-available")   # the node fetches the rest: normal
    assert state.unfinished_reason("g") == ""


def test_a_failed_sync_whose_graph_is_whole_in_the_rules_is_no_alarm(tmp_path, monkeypatch):
    """Dev node 2026-12-03 (FIX-0637): the core-snapshot fast path failed (SNAPSHOT_UNAVAILABLE) while
    every verified asset was compiled into rules — health said "the sync did not finish". Only a
    graph whole in the rules (every asset compiled, nothing stopped early) silences it."""
    from plugins.blackbox import ruleset, sync
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path))
    cfg = config.BlackboxConfig(context_graph_id="g")
    state.write("failed", context_graph_id="g", phase="snapshot-recovery-unavailable", error="SNAPSHOT_UNAVAILABLE")
    progress = {"assets_total": 2815, "assets_compiled": 2815, "stopped_early": ""}
    monkeypatch.setattr(ruleset, "verified_progress", lambda graph: dict(progress))
    assert sync.unfinished_reason(cfg) == ""
    progress["assets_compiled"] = 2000
    assert "SNAPSHOT_UNAVAILABLE" in sync.unfinished_reason(cfg)
    progress.update(assets_compiled=2815, stopped_early="the read ceiling was reached")
    assert "SNAPSHOT_UNAVAILABLE" in sync.unfinished_reason(cfg)
