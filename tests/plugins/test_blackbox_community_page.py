"""The community read v1 makes when no dashboard registered one keeps the dashboard's two gates (BB-124, BB-126).

``community.reports_reader()`` made its own reader on first use when no dashboard had registered one (an engine run
without the dashboard), and that reader read the store as soon as asked and believed every empty answer: no
readiness gate (BB-124: a poll sent in the first seconds after a store restart held a core for hours) and no
empty-read witness (BB-126: right after a restart the store answers "no reports" promptly while it holds them).
Contracts, for v1's ``threats.community`` (``engine.readings.community_record``) with no dashboard:
- the node answering but not listing the graph ready: the store is not read;
- with no earlier read, an empty read from a node inside its restart wait is not believed (could not tell);
- control: past the restart wait, an empty read is believed (a graph that really holds none).
Red on bc30625f50.
"""

from __future__ import annotations

from types import SimpleNamespace

import pytest

GRAPH = "did:dkg:context-graph:x"


class _Inline:
    """The node-read cache run inline: the producer at once, its None or NOT_ASKED kept as "no value"."""

    def __init__(self, *args, **kwargs):
        pass

    def get(self, key, producer, default, ttl=None):
        from plugins.blackbox.kernel import node_probe
        value = producer()
        return default if value is None or value is node_probe.NOT_ASKED else value


class _Node:
    """The engine wiring's view of a node that answers; *listed* says whether it lists the graph subscribed."""

    def __init__(self, listed):
        self.listed = listed

    def context_graphs(self):
        return [{"id": GRAPH, "subscribed": self.listed}]


@pytest.fixture
def no_dashboard(tmp_path, monkeypatch):
    """No reader registered, the node answering, every community read empty and counted, and *state* saying
    whether the graph is listed ready and the node is inside its restart wait."""
    from plugins.blackbox import community, ruleset, sync
    from plugins.blackbox.community import page as community_page
    from plugins.blackbox.engine import wiring as engine_wiring
    from plugins.blackbox.kernel import config, dkg_client, node_probe

    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path))
    state = {"listed": True, "starting": False, "reads": 0}
    cfg = config.BlackboxConfig(context_graph_id=GRAPH)

    def _read(client, cfg):
        state["reads"] += 1
        return community.CommunityRead(community.ReadState.AUTHORISED_EMPTY)

    monkeypatch.setattr(community_page._Registered, "reader", None)
    monkeypatch.setattr(community_page, "NodeReadCache", _Inline)
    monkeypatch.setattr(node_probe, "GRAPH_SETTLE_SECONDS", 0.0)
    monkeypatch.setattr(dkg_client.DkgClient, "context_graphs", lambda self: _Node(state["listed"]).context_graphs())
    monkeypatch.setattr(community, "read_verified_reports", _read)
    monkeypatch.setattr(community.MEMBERSHIP_STATUS, "read", lambda cfg: None)
    monkeypatch.setattr(ruleset, "peek", lambda cfg=None: SimpleNamespace(community={}, community_paused=False, synced_at=None))
    monkeypatch.setattr(sync, "node_starting", lambda cfg: state["starting"])
    wiring = engine_wiring.Wiring()
    monkeypatch.setattr(wiring, "config", lambda: cfg)
    monkeypatch.setattr(wiring, "node_reachable", lambda cfg=None: True)
    return wiring, cfg, state


def _fallback(wiring):
    """The reader v1's community read made and registered (none was before)."""
    from plugins.blackbox import community
    from plugins.blackbox.engine import readings
    readings.community_record(wiring)
    return community.reports_reader()


def test_without_a_dashboard_a_graph_not_listed_ready_is_not_read(no_dashboard):
    wiring, cfg, state = no_dashboard
    state["listed"] = False
    reader = _fallback(wiring)
    assert reader.read(cfg) is None
    assert state["reads"] == 0, "the store was read before the node listed the graph ready (BB-124)"


@pytest.mark.parametrize("starting", [True, False], ids=["inside the restart wait", "past it (control)"])
def test_without_a_dashboard_an_empty_read_right_after_a_restart_is_not_believed(no_dashboard, starting):
    wiring, cfg, state = no_dashboard
    state["starting"] = starting
    read = _fallback(wiring).read(cfg)
    assert state["reads"] >= 1
    if starting:
        assert read is None, "an empty read inside the node's restart wait was believed (BB-126)"
    else:
        assert read is not None and not read.reports
