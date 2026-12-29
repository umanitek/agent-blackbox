"""ONE "heavy job running" mark in the kernel (BB-120 (1), LES-137): sync writes it while a DKG snapshot job
recovers the store, and the readers that load the store on a timer pause while it stands.

BB-120: while the node recovered its store from a snapshot for 21 h, the dashboard's community read went on asking
the store every 20 s (the reports counts on the reports sub-graph) and the community pulse kept probing, each adding
load to a store that was already the bottleneck. Contracts:
- kernel.heavy_job: write(what) → running() says what until the mark is cleared or expires (a writer that died
  never pauses reads for good); a broken mark reads as "no job";
- ruleset's community pulse starts no beat while the mark stands, and keeps its slot for right after;
- the dashboard's community read does not touch the node while the mark stands, and is cached longer than 20 s;
- sync's snapshot run writes the mark while the job runs and clears it when the job ends.
"""

from __future__ import annotations

import argparse
import importlib
from dataclasses import replace

import pytest
from test_blackbox_core_snapshot import local_server   # the fixture the snapshot tests serve a node with


def _mark():
    return importlib.import_module("plugins.blackbox.kernel.heavy_job")


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    (tmp_path / "bb").mkdir()
    return tmp_path / "bb"


def test_the_mark_says_what_runs_until_cleared_or_expired(home):
    mark = _mark()
    assert mark.running() == ""
    mark.write("a DKG snapshot job")
    assert mark.running() == "a DKG snapshot job"
    mark.clear()
    assert mark.running() == ""
    mark.write("a DKG snapshot job", now=1000.0)
    assert mark.running(now=1000.0 + mark.MAX_SECONDS + 1) == ""   # its writer stopped refreshing it


def test_a_broken_mark_reads_as_no_job(home):
    mark = _mark()
    (home / mark.MARK_NAME).write_text("{not json", encoding="utf-8")
    assert mark.running() == ""


def test_the_community_pulse_starts_no_beat_while_a_heavy_job_runs(monkeypatch):
    from plugins.blackbox import community
    from plugins.blackbox.kernel.config import BlackboxConfig
    from plugins.blackbox.ruleset import pulse_beat
    cfg = BlackboxConfig(context_graph_id="did:dkg:context-graph:x", community_poll_interval=20)
    community.PULSE.reset()
    _mark().write("a DKG snapshot job")
    assert pulse_beat.pulse(cfg) is False
    assert community.PULSE.due(20), "the paused beat keeps its slot for right after the job"


def _app_with_a_synchronous_cache(monkeypatch, reads: list):
    """The real app, its node-read cache run inline (the producer at once) and its node answering, listing the
    graph subscribed and settled (BB-124's readiness: a test may change the listing after)."""
    from plugins.blackbox import community
    from plugins.blackbox.community import page as community_page
    from plugins.blackbox.dashboard import server
    from plugins.blackbox.engine import wiring as engine_wiring
    from plugins.blackbox.kernel import dkg_client, node_probe

    asked: dict[str, float] = {}

    class Inline:
        def __init__(self, *args, **kwargs):
            pass

        def get(self, key, producer, default, ttl=None):
            asked[key] = ttl
            value = producer()
            return default if value is None or value is node_probe.NOT_ASKED else value   # as the real cache

        def store(self, *args, **kwargs):
            return None

    class Answering:
        def __init__(self, *args, **kwargs):
            pass

        def reachable(self, cfg):
            return True

        def check_now(self, cfg):
            return True

    # The community read's cache is the community package's reader's own, and the node probe the engine wiring's.
    monkeypatch.setattr(server, "NodeReadCache", Inline)
    monkeypatch.setattr(community_page, "NodeReadCache", Inline)
    monkeypatch.setattr(engine_wiring, "NodeLiveness", Answering)
    monkeypatch.setattr(dkg_client.DkgClient, "context_graphs",
                        lambda self: [{"id": "did:dkg:context-graph:x", "subscribed": True}])
    monkeypatch.setattr(node_probe, "GRAPH_SETTLE_SECONDS", 0.0)
    monkeypatch.setattr(community, "read_verified_reports", lambda client, cfg: reads.append(1) or community.CommunityRead(
        community.ReadState.ROWS))
    monkeypatch.setenv("BLACKBOX_CONTEXT_GRAPH_ID", "did:dkg:context-graph:x")
    return server.create_app(), asked


def test_the_dashboards_community_read_waits_while_a_heavy_job_runs(monkeypatch):
    from _dashboard_token import dashboard_client
    reads: list = []
    app, asked = _app_with_a_synchronous_cache(monkeypatch, reads)
    client = dashboard_client(app, base_url="http://127.0.0.1:9700")
    _mark().write("a DKG snapshot job")
    client.get("/api/community-stats")
    assert reads == [], "the community read loaded the store while a snapshot job recovered it"
    _mark().clear()
    client.get("/api/community-stats")
    assert reads, "control: with no heavy job the read runs"
    assert (asked.get("community:verified") or 0) >= 60, "the community read is cached longer than 20 s"


def test_a_snapshot_run_marks_the_heavy_job_while_it_runs_and_clears_it_at_the_end(tmp_path, local_server, monkeypatch):  # health: allow F811 -- pytest injects the imported local_server fixture by parameter name
    from plugins.blackbox.sync import core_snapshot as core
    from test_blackbox_core_snapshot import cfg
    url, _calls, _state = local_server
    configured = replace(cfg(tmp_path), dkg_url=url)
    monkeypatch.setattr(core, "POLL_SECONDS", 0.01)
    monkeypatch.setattr(core.ruleset, "ready_sample", lambda *_, **__: 3)
    mark, seen = _mark(), []
    real_record = core._Progress.record

    def record(self, status, phase, **kwargs):
        seen.append(mark.running())
        return real_record(self, status, phase, **kwargs)

    monkeypatch.setattr(core._Progress, "record", record)
    core.run(core.SnapshotSyncClient(configured), configured, argparse.Namespace(wait=True, require_rules=True, timeout=5))
    assert any(seen), "no mark while the snapshot job ran"
    assert mark.running() == "", "the mark outlived the job"

