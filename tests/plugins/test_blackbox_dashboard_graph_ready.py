"""The dashboard's heavy store polls wait until the node reports the graph ready, back off after a failure and are
cached long (BB-124).

BB-124 (the 1.9.2 candidate on the test VM): an abandoned query kept the node's store at 100 % of a core for hours. It
was one of three dashboard polls sent in the first seconds after the store restarted, before the node was ready: the
graph totals (``ruleset.verified_download_totals``), and the community read behind the statistics (the reports and
their counts, ``community.read_verified_reports``). They were sent 1,100–1,500 times a day, and a failed one was sent
again at the next page poll. Contracts:
- neither poll is sent until the node's context-graph listing (an API call, never a store query) names the graph
  subscribed, and has for a short settle after the node started answering; a "not ready" is asked again only after a
  back-off;
- a failed node read is not sent again at the next poll: it backs off;
- the totals are read at most every ten minutes and the community read reused for fifteen.
Red on 7137c7a336.
"""

from __future__ import annotations

import pytest
from _dashboard_token import dashboard_client
from test_blackbox_heavy_job import _app_with_a_synchronous_cache

from tests.waiting import wait_until

GRAPH = "did:dkg:context-graph:x"


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    (tmp_path / "bb").mkdir()
    return tmp_path / "bb"


def _listing(monkeypatch, rows):
    """The node's context-graph listing answers *rows*; returns the list of times it was asked."""
    from plugins.blackbox.kernel import dkg_client
    asked: list[int] = []

    def context_graphs(self):
        asked.append(1)
        return list(rows)
    monkeypatch.setattr(dkg_client.DkgClient, "context_graphs", context_graphs)
    return asked


def _settle(monkeypatch, seconds):
    from plugins.blackbox.dashboard import node_probe
    monkeypatch.setattr(node_probe, "GRAPH_SETTLE_SECONDS", seconds, raising=False)


def test_the_community_read_is_not_sent_while_the_node_does_not_list_the_graph_subscribed(monkeypatch):
    reads: list = []
    app, _asked = _app_with_a_synchronous_cache(monkeypatch, reads)
    _listing(monkeypatch, [{"id": GRAPH, "subscribed": False}])
    dashboard_client(app, base_url="http://127.0.0.1:9700").get("/api/community-stats")
    assert reads == [], "the community read was sent to a node that does not list the graph ready"


def test_the_community_read_waits_for_the_settle_after_the_node_answers(monkeypatch):
    reads: list = []
    app, _asked = _app_with_a_synchronous_cache(monkeypatch, reads)
    _listing(monkeypatch, [{"id": GRAPH, "subscribed": True}])
    _settle(monkeypatch, 30.0)
    dashboard_client(app, base_url="http://127.0.0.1:9700").get("/api/community-stats")
    assert reads == [], "the community read was sent in the first seconds after the node answered"


def test_once_ready_the_community_read_runs_and_is_reused_for_fifteen_minutes(monkeypatch):
    reads: list = []
    app, asked = _app_with_a_synchronous_cache(monkeypatch, reads)
    _listing(monkeypatch, [{"id": GRAPH, "subscribed": True}])
    _settle(monkeypatch, 0.0)
    dashboard_client(app, base_url="http://127.0.0.1:9700").get("/api/community-stats")
    assert reads, "control: a ready graph is read"
    assert (asked.get("community:verified") or 0) >= 15 * 60


def test_the_graph_totals_are_not_read_while_the_node_does_not_list_the_graph_subscribed(monkeypatch):
    from plugins.blackbox import ruleset
    from plugins.blackbox.dashboard import sync_meter
    from plugins.blackbox.dashboard.sync_meter.download_counts import DownloadCountReader
    totals: list = []
    monkeypatch.setattr(ruleset, "verified_download_totals", lambda *args, **kwargs: totals.append(1))
    monkeypatch.setattr(sync_meter, "DownloadCountReader", lambda: DownloadCountReader(start=lambda work: work()))
    app, _asked = _app_with_a_synchronous_cache(monkeypatch, [])
    _listing(monkeypatch, [{"id": GRAPH, "subscribed": False}])
    dashboard_client(app, base_url="http://127.0.0.1:9700").get("/api/verified-sync")
    assert totals == [], "the graph totals were asked of a node that does not list the graph ready"


class _Clock:
    def __init__(self):
        self.at = 1_000.0

    def __call__(self):
        return self.at


def _reader(read):
    from plugins.blackbox.dashboard.sync_meter.download_counts import DownloadCountReader
    clock = _Clock()
    return DownloadCountReader(clock=clock, start=lambda work: work(), read=read), clock


def _cfg():
    return type("Cfg", (), {"context_graph_id": GRAPH})()


def test_the_totals_are_read_at_most_every_ten_minutes():
    from plugins.blackbox import ruleset
    reads: list = []
    reader, clock = _reader(lambda cfg: reads.append(1) or ruleset.DownloadTotals(assets=1, triples=2))
    reader.reading(_cfg(), reachable=True)
    clock.at += 10 * 60 - 1
    reader.reading(_cfg(), reachable=True)
    assert len(reads) == 1, "the totals were read again within ten minutes"


def test_a_failed_totals_read_backs_off():
    from plugins.blackbox.dashboard.sync_meter import download_counts
    reads: list = []
    reader, clock = _reader(lambda cfg: reads.append(1))   # every read fails (no count)
    reader.reading(_cfg(), reachable=True)
    clock.at += download_counts.REFRESH_SECONDS + 1
    reader.reading(_cfg(), reachable=True)
    assert len(reads) == 1, "a failed read was sent again at the regular pace"
    clock.at += download_counts.REFRESH_SECONDS
    reader.reading(_cfg(), reachable=True)
    assert len(reads) == 2, "control: it is read again after the back-off"


def test_a_failed_node_read_is_not_sent_again_at_the_next_poll():
    from plugins.blackbox.dashboard.node_probe import NodeReadCache, RepeatGate
    cache = NodeReadCache(default_ttl=20.0, slow_seconds=10.0, log_gate=RepeatGate())
    calls: list = []
    cache.get("community:verified", lambda: calls.append(1), None, ttl=900.0)   # the producer answers None: failed
    wait_until(lambda: calls and "community:verified" not in cache._busy, what="the first read to end")
    cache.get("community:verified", lambda: calls.append(1), None, ttl=900.0)
    wait_until(lambda: "community:verified" not in cache._busy, what="any second read to end")
    assert len(calls) == 1, "a failed read was sent again at the next poll"


def test_a_poll_a_gate_held_back_is_tried_again_at_the_next_poll():
    """Only a read that was sent and failed backs off: one the readiness gate held back (``NOT_ASKED``) waits for
    nothing, so the first read after the graph turns ready is not delayed."""
    from plugins.blackbox.dashboard.node_probe import NOT_ASKED, NodeReadCache, RepeatGate
    cache = NodeReadCache(default_ttl=20.0, slow_seconds=10.0, log_gate=RepeatGate())
    calls: list = []
    cache.get("community:verified", lambda: calls.append(1) or NOT_ASKED, None, ttl=900.0)
    wait_until(lambda: calls and "community:verified" not in cache._busy, what="the held-back poll to end")
    assert cache.get("community:verified", lambda: calls.append(1) or "read", None, ttl=900.0) is None
    wait_until(lambda: len(calls) == 2 and "community:verified" not in cache._busy, what="the next poll to read")
    assert cache.get("community:verified", lambda: "again", None, ttl=900.0) == "read"
