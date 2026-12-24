"""An empty community read right after a node or store restart is "could not tell", never "0 reports" (BB-126).

The test droplet's replay (2026-12-22): for about 55 s after every node or store restart the store answered the
community read PROMPTLY with no rows while it held 82-84 reports, and the node's listing already said subscribed
and synced, so the dashboard showed "0 reports". ``query_rows`` believes a prompt empty answer (only a slow one is
a timeout's signature), and the dashboard's 30 s readiness settle is shorter than that window. Contracts (the
dashboard's community read behind the statistics):
- a read with no reports after one that had some keeps the reports shown until the emptiness has lasted the
  community tier's own witness (``ruleset.COMMUNITY_EMPTY_READ_WITNESS_SECONDS``, the rule detection already
  follows); a read with reports ends the spell;
- with no earlier read, an empty read from a node still inside its restart wait (``sync.node_starting``) is not
  believed; from a node past it, it is (a graph that really holds none);
- a node that refuses the read (503 STORE_SCHEDULER_BUSY) gives an unavailable read: could not tell, kept cached
  and asked again only after the cache's back-off (BB-124).
Red on 6740cd7deb.
"""

from __future__ import annotations

import pytest
from _dashboard_token import dashboard_client

GRAPH = "did:dkg:context-graph:x"


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    (tmp_path / "bb").mkdir()
    return tmp_path / "bb"


class _Clock:
    def __init__(self):
        self.at = 1_000_000.0

    def __call__(self):
        return self.at


@pytest.fixture
def app(monkeypatch):
    """The real app with its community read answering *reads* in turn, what each load returned recorded, the node
    answering and listing the graph ready, and *starting* saying whether the node is inside its restart wait."""
    from plugins.blackbox import community, sync
    from plugins.blackbox.community import page as community_page
    from plugins.blackbox.dashboard import server
    from plugins.blackbox.engine import wiring as engine_wiring
    from plugins.blackbox.kernel import dkg_client, node_probe

    state = {"reads": [], "loaded": [], "starting": False}

    class Recording:
        def __init__(self, *args, **kwargs):
            pass

        def get(self, key, producer, default, ttl=None):
            if key != "community:verified":
                return default
            value = producer()
            state["loaded"].append(value)
            return default if value is None or value is node_probe.NOT_ASKED else value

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
    monkeypatch.setattr(server, "NodeReadCache", Recording)
    monkeypatch.setattr(community_page, "NodeReadCache", Recording)
    monkeypatch.setattr(engine_wiring, "NodeLiveness", Answering)
    monkeypatch.setattr(dkg_client.DkgClient, "context_graphs", lambda self: [{"id": GRAPH, "subscribed": True}])
    monkeypatch.setattr(node_probe, "GRAPH_SETTLE_SECONDS", 0.0)
    monkeypatch.setattr(community, "read_verified_reports", lambda client, cfg: state["reads"].pop(0))
    monkeypatch.setattr(sync, "node_starting", lambda cfg: state["starting"])
    monkeypatch.setenv("BLACKBOX_CONTEXT_GRAPH_ID", GRAPH)
    clock = _Clock()
    monkeypatch.setattr(node_probe.time, "time", clock)
    client = dashboard_client(server.create_app(), base_url="http://127.0.0.1:9700")
    return client, state, clock


def _with_reports():
    from plugins.blackbox import community
    report = community.VerifiedReport(subject="urn:guardian:report:r1", identifier="ioc:domain:evil.example",
                                      author="ab" * 32, reporter="0x" + "1" * 40, severity="high")
    return community.CommunityRead(community.ReadState.ROWS, reports=(report,))


def _empty():
    from plugins.blackbox import community
    return community.CommunityRead(community.ReadState.AUTHORISED_EMPTY)


def _poll(client):
    client.get("/api/community-stats")


def test_an_empty_read_after_one_with_reports_keeps_the_reports_until_witnessed(app):
    from plugins.blackbox import ruleset
    client, state, clock = app
    full, empty, later = _with_reports(), _empty(), _empty()
    state["reads"] = [full, empty, later]
    _poll(client)
    clock.at += 60
    _poll(client)
    assert state["loaded"][-1] is None, "an empty read right after a restart replaced the reports"
    clock.at += ruleset.COMMUNITY_EMPTY_READ_WITNESS_SECONDS
    _poll(client)
    assert state["loaded"][-1] is later, "control: an emptiness that lasted the witness is believed"


def test_a_read_with_reports_ends_the_spell(app):
    client, state, clock = app
    first, empty, again, empty_again = _with_reports(), _empty(), _with_reports(), _empty()
    state["reads"] = [first, empty, again, empty_again]
    for _ in range(4):
        _poll(client)
        clock.at += 60
    assert state["loaded"] == [first, None, again, None]


def test_with_no_earlier_read_an_empty_read_from_a_node_still_starting_is_not_believed(app):
    client, state, _clock = app
    state["starting"], state["reads"] = True, [_empty()]
    _poll(client)
    assert state["loaded"] == [None], "a node inside its restart wait was believed to hold no reports"


def test_with_no_earlier_read_an_empty_graph_past_the_restart_wait_is_believed(app):
    client, state, _clock = app
    empty = _empty()
    state["reads"] = [empty]
    _poll(client)
    assert state["loaded"] == [empty]


def test_a_node_refusing_the_read_as_busy_is_could_not_tell():
    """The replay's later window (store + 86 s): the node answers 503 STORE_SCHEDULER_BUSY; the read is unavailable, so the
    dashboard keeps what it showed and its cache asks again only after a back-off (test_blackbox_dashboard_graph_ready)."""
    from plugins.blackbox import community
    from plugins.blackbox.kernel.config import BlackboxConfig
    from plugins.blackbox.kernel.dkg_client import DkgClient, DkgError

    class Busy(DkgClient):
        def request(self, method, path, payload=None, **kwargs):
            raise DkgError("POST /api/query 503: STORE_SCHEDULER_BUSY", status_code=503)

    read = community.read_verified_reports(Busy("http://127.0.0.1:9"), BlackboxConfig(context_graph_id=GRAPH))
    assert read.state is community.ReadState.UNAVAILABLE
