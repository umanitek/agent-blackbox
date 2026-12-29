"""Snapshot jobs keep coverage, usable rules, profile trust and failures distinct."""
import argparse
import json
import threading
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from _blackbox_loader import load_blackbox

config = load_blackbox("kernel.config")
settings = load_blackbox("kernel.snapshot_config")
core = load_blackbox("sync.core_snapshot")
native = load_blackbox("sync.native")
profile = load_blackbox("sync.node_profile")
direct = load_blackbox("ruleset.direct.client")


def cfg(tmp_path, mode="core-cache"):
    return config.BlackboxConfig(detection_backend="dkg", dkg_home=str(tmp_path),
        snapshot_sync=settings.SnapshotSyncConfig("1", ("configured-core",), mode))


@pytest.fixture
def local_server():
    calls = []
    state = {"terminal": "complete", "current": True}
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass
        def answer(self):
            body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", "0"))) or b"{}")
            calls.append((self.command, self.path, body))
            if self.path == "/api/context-graph/subscribe":
                reply = {"subscribed": True}
            elif self.path == "/api/query/bounded":
                reply = {"acceptedMode": body.get("chainEvidenceMode"), "chainEvidenceMode": body.get("chainEvidenceMode")}
            elif self.command == "POST":
                state["request"] = body
                reply = {"id": "owned", "state": "running", "request": body}
            elif "request" not in state:
                reply = {"state": "idle"}
            else:
                reply = {"id": "owned", "state": state["terminal"], "request": state["request"],
                         "result": {"mode": state["request"]["mode"], "current": state["current"],
                                    "completeAsOfSnapshot": True, "assets": 12, "committed": state.get("committed", 12)},
                         **({"error": state["error"]} if state.get("error") else {})}
            data = json.dumps(reply).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        do_GET = answer
        do_POST = answer
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}", calls, state
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


def test_config_requires_operator_trust_and_preserves_unconfigured_profiles():
    assert settings.snapshot_config({}) is None
    parsed = settings.snapshot_config({"detection_backend": "dkg", "snapshot_sync": {
        "on_chain_id": "1", "trusted_core_peers": ["core"]}})
    assert parsed.mode == "core-cache"
    for patch in ({"mode": "auto"}, {"trusted_core_peers": []}, {"on_chain_id": "01"}):
        with pytest.raises(ValueError):
            settings.snapshot_config({"detection_backend": "dkg", "snapshot_sync": {
                "on_chain_id": "1", "trusted_core_peers": ["core"], **patch}})
    assert settings.snapshot_config({"snapshot_sync": {"on_chain_id": "1", "trusted_core_peers": ["core"]}}).mode == "core-cache"


def test_route_and_managed_profile_do_not_start_competing_recovery(tmp_path):
    configured = cfg(tmp_path)
    assert native.route(configured, lambda _: 9) is core.sync
    switches = profile.node_sync_settings(configured)
    assert switches["DKG_SYNC_ON_CONNECT_ENABLED"] == "0"
    assert switches["DKG_SYNC_RECONCILER_ENABLED"] == "0"


def test_snapshot_profile_keeps_the_vm_reconciler_so_progress_knows_the_graph_size(tmp_path):
    """Product decision (2026-10-28): the progress bar needs the graph's size mid-sync, and on the
    snapshot path the VM reconciler's pass line (pending=N) is the only place the node
    states it — so the snapshot profile keeps that reconciler on."""
    assert profile.node_sync_settings(cfg(tmp_path))["DKG_VM_RECONCILER_ENABLED"] == "1"


@pytest.mark.parametrize("terminal,current,expected", [("complete", True, 0), ("complete", False, 2), ("failed", True, 2)])
def test_real_http_job_waits_for_coverage_and_never_upgrades_failed_job(tmp_path, local_server, monkeypatch, terminal, current, expected):
    url, calls, server_state = local_server
    server_state.update(terminal=terminal, current=current)
    configured = replace(cfg(tmp_path), dkg_url=url)
    monkeypatch.setattr(core, "POLL_SECONDS", 0.01)
    monkeypatch.setattr(core.ruleset, "ready_sample", lambda *_, **__: 3)
    result = core.run(core.SnapshotSyncClient(configured), configured,
                      argparse.Namespace(wait=True, require_rules=True, timeout=5))
    assert result == expected
    assert sum(method == "POST" and path == core.PATH for method, path, _ in calls) == 1
    subscriptions = [i for i, (_, path, _) in enumerate(calls) if path == "/api/context-graph/subscribe"]
    assert not subscriptions if terminal == "failed" else all(i > 2 for i in subscriptions)
    recorded = core.state.read_for_graph(configured.context_graph_id)
    assert recorded["detection_ready"] is True
    assert recorded["graph_complete"] is (terminal == "complete" and current)
    if terminal == "failed":
        assert recorded["status"] == "failed"


def test_profile_a_b_a_keeps_explicit_query_trust_and_job_state_separate(tmp_path, local_server, monkeypatch):
    url, _, _ = local_server
    import hermes_yaml as yaml
    a, b = tmp_path / "a", tmp_path / "b"
    for home, mode, graph in [(a, "core-cache", "a"), (b, "rpc-only", "b")]:
        home.mkdir()
        (home / "config.yaml").write_text(yaml.safe_dump({"plugins": {"entries": {"blackbox": {
            "detection_backend": "dkg", "context_graph_id": graph, "dkg_url": url,
            "dkg_home": str(home / "dkg"), "snapshot_sync": {"on_chain_id": "1",
            "trusted_core_peers": ["core"], "mode": mode}}}}}))
    for home, mode, graph in [(a, "core-cache", "a"), (b, "rpc-only", "b"), (a, "core-cache", "a")]:
        monkeypatch.setenv("HERMES_HOME", str(home))
        configured = config.load_blackbox_config()
        assert configured.snapshot_sync.mode == mode
        client = direct.LocalGraphClient(configured)
        assert client.request("POST", "/api/query/bounded", {"contextGraphId": graph})["acceptedMode"] == mode
        core.state.write("partial", context_graph_id=graph, chain_evidence_mode=mode)
        assert core.state.read_for_graph(graph)["chain_evidence_mode"] == mode
        assert not core.state.read_for_graph("b" if graph == "a" else "a")
    assert (a / "blackbox" / "authoritative-sync.json").exists()
    assert (b / "blackbox" / "authoritative-sync.json").exists()


def test_matching_running_job_is_observed_without_second_post(tmp_path, local_server, monkeypatch):
    url, calls, server_state = local_server
    configured = replace(cfg(tmp_path), dkg_url=url)
    server_state.update(terminal="running", request={"contextGraphId": configured.context_graph_id,
        "onChainId": "1", "trustedCorePeerIds": ["configured-core"], "mode": "core-cache"})
    monkeypatch.setattr(core.ruleset, "ready_sample", lambda *_, **__: 1)
    args = argparse.Namespace(wait=False, require_rules=True, timeout=1)
    assert core.run(core.SnapshotSyncClient(configured), configured, args) == 0
    assert not any(method == "POST" for method, _, _ in calls)
    server_state["request"]["mode"] = "rpc-only"
    assert core.run(core.SnapshotSyncClient(configured), configured, args) == 2
    assert not any(method == "POST" for method, _, _ in calls)


def test_missing_trust_acknowledgment_is_unavailable(tmp_path, monkeypatch):
    configured = cfg(tmp_path)
    local_http = load_blackbox("kernel.local_http")
    monkeypatch.setattr(local_http, "request", lambda *_, **__: (200, b'{"version":1}'))
    with pytest.raises(direct.GraphReadUnavailable, match="CHAIN_EVIDENCE_MODE_UNACKNOWLEDGED"):
        direct.LocalGraphClient(configured).request("POST", "/api/entities/search", {"contextGraphId": "g"})


def test_a_wait_on_a_running_snapshot_job_says_what_it_waits_for(tmp_path, local_server, monkeypatch, capsys):
    """BB-120: `blackbox sync --wait` watched a DKG snapshot job for 20 minutes and printed nothing."""
    url, _, server_state = local_server
    configured = replace(cfg(tmp_path), dkg_url=url)
    server_state.update(terminal="running")
    monkeypatch.setattr(core, "POLL_SECONDS", 0.01)
    monkeypatch.setattr(core, "STALL_SECONDS", 0.2)
    monkeypatch.setattr(core.ruleset, "ready_sample", lambda *_, **__: 0)
    core.run(core.SnapshotSyncClient(configured), configured, argparse.Namespace(wait=True, require_rules=True, timeout=0.3))
    assert "Waiting: the DKG snapshot job is running" in capsys.readouterr().out



# ------------------------------------------------ a job only for a reason, never on a failing loop (BB-120)

class _Scope:
    """The cached verified scope a sync reads its reasons from: *changed* assets, none unreadable."""
    def __init__(self, changed=(), listing_problem=""):
        from plugins.blackbox.ruleset.live.asset_facts import AssetFacts
        self.ready, self.listing_problem, self.store_url = True, listing_problem, ""
        self.changed_assets = frozenset(changed)
        self.assertion_graphs = frozenset(changed) or frozenset({"urn:a"})
        self.asset_facts = {graph: AssetFacts(changed="7:1:2:3:4") for graph in changed}


def _reasons(monkeypatch, scope, loading=False, home=None):
    if home is not None:   # the back-off record and the sync state: one home per test
        monkeypatch.setenv("BLACKBOX_HOME", str(home / "bb"))
    monkeypatch.setattr(core.ruleset, "peek", lambda _cfg: type("Rules", (), {"verified_scope": scope})())
    monkeypatch.setattr(core.ruleset.live.first_load, "still_loading", lambda _graph: loading)
    monkeypatch.setattr(core, "_store_busy", lambda _cfg, _scope: "", raising=False)
    monkeypatch.setattr(core.ruleset, "ready_sample", lambda *_, **__: 3)
    monkeypatch.setattr(core, "POLL_SECONDS", 0.01)


def _posts(calls):
    return sum(method == "POST" and path == core.PATH for method, path, _ in calls)


def _run(configured, **args):
    return core.run(core.SnapshotSyncClient(configured), configured,
                    argparse.Namespace(**{"wait": True, "require_rules": True, "timeout": 2, **args}))


def test_no_job_is_started_when_the_node_holds_every_asset_and_none_changed(tmp_path, local_server, monkeypatch, capsys):
    """BB-120: the dashboard started (or watched) a full DKG snapshot job every 20 minutes on a node
    that held the whole graph; each one failed under load and added to it."""
    url, calls, _state = local_server
    _reasons(monkeypatch, _Scope(), home=tmp_path)
    assert _run(replace(cfg(tmp_path), dkg_url=url)) == 0
    assert _posts(calls) == 0
    assert "No DKG snapshot job started" in capsys.readouterr().out


def test_a_job_is_started_for_assets_that_changed(tmp_path, local_server, monkeypatch):
    url, calls, _state = local_server
    _reasons(monkeypatch, _Scope(changed=["urn:a"]), home=tmp_path)
    _run(replace(cfg(tmp_path), dkg_url=url))
    assert _posts(calls) == 1


def test_after_a_failed_job_the_next_automatic_one_waits_its_back_off(tmp_path, local_server, monkeypatch, capsys):
    """A job that commits nothing new (the same 847 again: a busy store) backs off (BB-120)."""
    url, calls, server_state = local_server
    server_state.update(terminal="failed", error="Snapshot recovery incomplete: 847/2815 committed")
    _reasons(monkeypatch, _Scope(changed=["urn:a"]), home=tmp_path)
    configured = replace(cfg(tmp_path), dkg_url=url)
    for _ in range(2):   # the first got 847 (progress, so the next goes on); the second got none more
        _run(configured)
        server_state.pop("request", None)             # the node is idle again
    capsys.readouterr()
    assert _run(configured) == 0
    assert _posts(calls) == 2, "a job started right after one that committed nothing new"
    said = capsys.readouterr().out
    assert "last DKG snapshot job failed" in said and "847/2815" in said and "next try" in said


def test_a_job_the_nodes_hour_ended_with_more_committed_is_followed_at_once_and_one_with_none_new_backs_off(
        tmp_path, local_server, monkeypatch):
    """A first sync is longer than the node's own one-hour job limit (DKG 10.1.2 ends a snapshot job at an hour,
    "N/M committed (job time limit reached)", and the next job skips what is held). Counted as a failure, each hour
    added a back-off of 20 min, 40, 80 ... 4 h: a fresh Linux VM held 312 of 2,926 assets after the first hour and
    verified lookups waited many hours more. A job that committed more than the last goes on at once; one that
    committed nothing new still backs off (BB-120)."""
    url, calls, server_state = local_server
    _reasons(monkeypatch, _Scope(changed=["urn:a"]), loading=True, home=tmp_path)
    configured = replace(cfg(tmp_path), dkg_url=url)
    for committed, posts in ((312, 1), (640, 2), (640, 3), (640, 3)):
        server_state.update(terminal="failed", error=f"Snapshot recovery incomplete: {committed}/2926 committed "
                                                      "(job time limit reached)")
        _run(configured)
        server_state.pop("request", None)             # the node is idle again
        assert _posts(calls) == posts, (committed, _posts(calls))


def test_a_failed_job_says_how_many_assets_it_committed_of_how_many(tmp_path, local_server, monkeypatch):
    """The node's job reply has no counts while it runs; its failure says "N/M committed": the sync record keeps
    both, so status and the dashboard show how far the first sync has come."""
    url, _calls, server_state = local_server
    server_state.update(terminal="failed", error="Snapshot recovery incomplete: 312/2926 committed (job time limit reached)")
    _reasons(monkeypatch, _Scope(changed=["urn:a"]), loading=True, home=tmp_path)
    configured = replace(cfg(tmp_path), dkg_url=url)
    _run(configured)
    recorded = core.state.read_for_graph(configured.context_graph_id)
    assert (recorded.get("committed"), recorded.get("assets")) == (312, 2926)


def test_no_job_is_started_while_the_store_answers_slowly(tmp_path, local_server, monkeypatch, capsys):
    url, calls, _state = local_server
    _reasons(monkeypatch, _Scope(changed=["urn:a"]), home=tmp_path)
    monkeypatch.setattr(core, "_store_busy", lambda _cfg, _scope: "a read took 4.0 s", raising=False)
    assert _run(replace(cfg(tmp_path), dkg_url=url)) == 0
    assert _posts(calls) == 0
    assert "busy" in capsys.readouterr().out


def test_the_nodes_own_reason_reaches_the_sync_state_and_health(tmp_path, local_server, monkeypatch):
    """The node says why its job failed; the sync record and health's "did not finish" say it too,
    even when every listed asset is compiled (the node itself is still missing assets)."""
    sync = load_blackbox("sync")
    url, _calls, server_state = local_server
    server_state.update(terminal="failed", error="Snapshot recovery incomplete: 847/2815 committed")
    _reasons(monkeypatch, _Scope(changed=["urn:a"]), home=tmp_path)
    configured = replace(cfg(tmp_path), dkg_url=url)
    monkeypatch.setattr(core.ruleset, "verified_progress", lambda _graph: {"assets_total": 9, "assets_compiled": 9})
    _run(configured)
    recorded = core.state.read_for_graph(configured.context_graph_id)
    assert recorded["status"] == "failed" and "847/2815" in recorded["error"]
    assert "847/2815" in sync.unfinished_reason(configured)


# ------------------------------------------------ the rules' schedule, and a bounded wait (BB-PENDING-6688ab, -9bce7b)

def _compiled(tmp_path, url):
    """The VM's configuration: the compiled local rules (not the per-call graph backend)."""
    return replace(cfg(tmp_path), dkg_url=url, detection_backend=config.BlackboxConfig().detection_backend)


class _Rules:
    def __init__(self, due_in):
        self.verified_scope, self.synced_at, self._due = _Scope(), 1.0, due_in

    def refresh_due(self, _interval):
        import time
        return time.time() + self._due

    def source_count(self, _source):
        return 0


def test_a_sync_that_starts_no_job_still_refreshes_the_rules_when_they_are_due(tmp_path, local_server, monkeypatch):
    """On 1.9.2b the dashboard ran `blackbox sync` every 6 s: a sync that starts no job returned
    without the rules refresh, so the rules' next refresh stayed in the past and the dashboard,
    which waits for it, ran the sync again at once."""
    url, calls, _state = local_server
    _reasons(monkeypatch, _Scope(), home=tmp_path)
    refreshed = []
    monkeypatch.setattr(core.ruleset, "refresh", lambda *_a, **k: refreshed.append(k.get("force_query")) or _Rules(3600))
    monkeypatch.setattr(core.ruleset, "peek", lambda _cfg: _Rules(-1))
    assert _run(_compiled(tmp_path, url)) == 0 and _posts(calls) == 0
    assert refreshed == [False] or refreshed == [None], "a due refresh was not run (or was forced)"
    monkeypatch.setattr(core.ruleset, "peek", lambda _cfg: _Rules(3600))
    refreshed.clear()
    _run(_compiled(tmp_path, url))
    assert refreshed == [], "rules not yet due were refreshed again"


def test_a_wait_rereads_rarely_forces_once_and_stops_after_repeated_failed_reads(tmp_path, local_server, monkeypatch, capsys):
    """On 1.9.2b one automatic `sync --wait` re-read the whole verified graph for 18 minutes (every
    30 s while the job ran, every 2 s poll once it was complete) while the store held a core."""
    url, calls, _state = local_server
    _reasons(monkeypatch, _Scope(changed=["urn:a"]), home=tmp_path)
    reads = []

    def refresh(*_a, **k):
        reads.append(bool(k.get("force_query")))
        raise core.ruleset.RulesetRefreshIncomplete("store busy")
    monkeypatch.setattr(core.ruleset, "refresh", refresh)
    monkeypatch.setattr(core, "LOCAL_REREAD_SECONDS", 0.05, raising=False)
    monkeypatch.setattr(core, "STALL_SECONDS", 1.0)   # the base kept going for its 600 s stall limit
    configured = _compiled(tmp_path, url)
    assert _run(configured, timeout=3) == 2
    assert len(reads) <= 3 and True in reads, f"{reads}: re-reads of a store that kept failing"
    recorded = core.state.read_for_graph(configured.context_graph_id)
    assert "rules not ready yet" in recorded["error"]
    assert "Rules not ready yet" in capsys.readouterr().out
    _state.pop("request", None)
    _run(configured)
    assert _posts(calls) == 1, "the next automatic sync started a job right away"


class _OldRules(_Rules):
    """The cache a normal refresh hands back while the store is busy: the 281 rules from before the job."""

    def source_count(self, _source):
        return 281


def test_a_forced_read_that_failed_is_forced_again_and_never_replaced_by_the_old_cache(tmp_path, local_server, monkeypatch):
    """Review of fc23dcf932 (LES-159): the forced read was marked done before it ran; when it failed
    (refresh lock unavailable), a later ordinary read handed back the cached pre-job rules, readiness
    read "ready" and `sync --wait --require-rules` exited 0 "complete" on 281 old rules."""
    url, _calls, _state = local_server
    _reasons(monkeypatch, _Scope(changed=["urn:a"]), home=tmp_path)
    reads = []

    def refresh(*_a, **k):
        reads.append(bool(k.get("force_query")))
        if k.get("force_query"):
            raise core.ruleset.RulesetRefreshLockUnavailable("post-barrier ruleset refresh lock is unavailable")
        return _OldRules(3600)
    monkeypatch.setattr(core.ruleset, "refresh", refresh)
    monkeypatch.setattr(core, "LOCAL_REREAD_SECONDS", 0.05, raising=False)
    monkeypatch.setattr(core, "STALL_SECONDS", 1.0)
    configured = _compiled(tmp_path, url)
    assert _run(configured, timeout=3) == 2, "the wait called old cached rules complete"
    after_coverage = reads[reads.index(True):]
    assert len(after_coverage) >= 2 and all(after_coverage), f"a read after the failed forced one was not forced: {reads}"
    assert "rules not ready yet" in core.state.read_for_graph(configured.context_graph_id)["error"]


def test_a_no_job_sync_waits_for_another_refresh_and_survives_any_error(tmp_path, local_server, monkeypatch, capsys):
    """Review of 85e1b10f45: refresh_if_due caught two error types (any other ended the sync with a
    traceback), and with another process holding the refresh lock it returned the old cache without
    a new timestamp, so the dashboard ran the sync again 5 s later. It waits for that refresh now
    (and adopts its generation), and any error is said as could-not-tell."""
    url, _calls, _state = local_server
    _reasons(monkeypatch, _Scope(), home=tmp_path)
    asked = []

    def refresh(*_a, **k):
        asked.append(k.get("wait_for_lock"))
        raise ValueError("an unexpected store answer")
    monkeypatch.setattr(core.ruleset, "refresh", refresh)
    monkeypatch.setattr(core.ruleset, "peek", lambda _cfg: _Rules(-1))
    assert _run(_compiled(tmp_path, url)) == 0
    assert asked == [True], "the refresh did not wait for the one another process is running"
    assert "could not tell" in capsys.readouterr().out.lower()
