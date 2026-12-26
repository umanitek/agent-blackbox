"""A sync that did nothing is never recorded, or told, as a finished one (BB-190, LES-159).

A fresh 4 GB Linux machine held 164 of about 2,800 verified assets when the node restarted. The next sync started no
snapshot job (the store was busy) and returned 0; the managed sync had already written "running" over the last job's
record, read that 0 as "done", and "done" ended the first download. From then on no sync asked the node for the rest,
``sync --wait`` said "done" in seconds, and a lookup of a value whose record had not arrived said "not listed".

Contracts, through the real managed sync, snapshot route, sync record, first-load note and v1 route:
- a sync that starts no job leaves the last job's record as it was, and ends no first download;
- waited for while the first download is unfinished, it does not exit 0, nor does the engine's job read ``done``;
- the lookup says could-not-tell until the download is proven complete, and the next sync asks the node again;
- a node that held assets and came back without its subscription (BB-200: killed mid-download) is subscribed again by
  the next sync, before any job and whether or not one starts, with shared memory only if it had it; never while a
  job runs, never on a fresh node (its first job subscribes), never on a listing that could not be read;
- a node that holds nothing yet but lists the graph as not followed is subscribed before its job, which DKG would
  refuse; and a lookup on a node that holds nothing could not tell, also when the installer left no mark;
- a person whose sync the engine ran is told the node was subscribed again, once, by the sync that did it;
- a person's ``--timeout`` ends the wait on the engine's job, which goes on in the engine;
- status and the dashboard's health say a first download that is not complete, never "ok - nothing to do";
- one ordinary reboot mid-download (macOS, 713 of 2,815): the node comes back following nothing, and the syncs after
  it subscribe it, never write ``loaded`` or say "live" before the graph is whole, and finish the download;
- a machine that already carries the false ``loaded`` a 1.10.0 test build wrote recovers by itself after the upgrade;
- a snapshot job that covered every asset IS the proof: ``done``, synced, and the first download over.
Red on 098f2ddaea.
"""

from __future__ import annotations

import argparse
import json
from types import SimpleNamespace

import pytest
from _blackbox_loader import load_blackbox
from _v1_app import as_agent, build_v1

config = load_blackbox("kernel.config")
constants = load_blackbox("kernel.constants")
snapshot_config = load_blackbox("kernel.snapshot_config")
command = load_blackbox("sync.command")
core = load_blackbox("sync.core_snapshot")
managed_node = load_blackbox("sync.managed_node")
meter = load_blackbox("sync.meter")
person = load_blackbox("sync.background.person")
ruleset = load_blackbox("ruleset")
state = load_blackbox("sync.state")
sync = load_blackbox("sync")
first_load = ruleset.live.first_load
lookup = load_blackbox("ruleset.live.lookup")

GRAPH = constants.DEFAULT_CONTEXT_GRAPH_ID
ASSETS = 2_815
BUSY = "a read took 4.0 s"


class _Node:
    """The node's snapshot-job route: idle until a job is asked for, which then covers every asset at once; and its
    listing of the graphs it follows. *log* holds what was asked of it, in order."""

    def __init__(self):
        self.asked, self.job, self.log = 0, {"state": "idle"}, []
        self.listed = [{"id": GRAPH, "subscribed": True}]

    def context_graphs(self):
        if self.listed is None:
            raise load_blackbox("kernel.dkg_client").DkgError("the node is busy")
        return self.listed

    def subscribe_context_graph(self, graph, *, include_shared_memory=True):
        self.log.append(("subscribe", graph, include_shared_memory))
        self.listed = [{"id": graph, "subscribed": True}]
        return {"subscribed": graph}

    def request(self, method, _path, body=None, timeout=15):
        if method == "POST":
            self.asked += 1
            self.log.append("job")
            if any(row["id"] == GRAPH and not row["subscribed"] for row in self.listed or ()):   # DKG 10.1.2 refuses it
                self.job = {"id": "job-1", "state": "failed", "request": body, "error": "Graph subscription is inactive"}
                return self.job
            self.job = {"id": "job-1", "state": "complete", "request": body,
                        "result": {"mode": body["mode"], "current": True, "completeAsOfSnapshot": True,
                                   "assets": ASSETS, "committed": ASSETS}}
        return self.job


@pytest.fixture
def machine(tmp_path, monkeypatch):
    """A managed install mid first download: 164 assets held, the last job cut off, the store busy."""
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    (tmp_path / "bb").mkdir()
    (tmp_path / "node").mkdir()
    (tmp_path / "dkg").write_text("", encoding="utf-8")
    cfg = config.BlackboxConfig(
        context_graph_id=GRAPH, graph_peer_id=constants.DEFAULT_GRAPH_PEER_ID, detection_backend="dkg",
        dkg_home=str(tmp_path / "node"), dkg_bin=str(tmp_path / "dkg"),
        snapshot_sync=snapshot_config.SnapshotSyncConfig("1", ("configured-core",), "core-cache"))
    node = _Node()
    scope = SimpleNamespace(ready=True, listing_problem="", store_url="", changed_assets=frozenset(),
                            assertion_graphs=frozenset({"urn:a"}), asset_facts={})
    monkeypatch.setattr(command, "load_blackbox_config", lambda: cfg)
    monkeypatch.setattr(core, "load_blackbox_config", lambda: cfg)
    monkeypatch.setattr(command.direct_preflight, "valid", lambda _cfg: True)
    monkeypatch.setattr(managed_node, "_set_persisted_dkg_sync_state", lambda _cfg: False)
    monkeypatch.setattr(managed_node, "_managed_dkg_sync_mode_matches", lambda *_a: True)
    monkeypatch.setattr(core, "SnapshotSyncClient", lambda _cfg: node)
    monkeypatch.setattr(core.DkgClient, "for_config", lambda *_a, **_k: node)
    monkeypatch.setattr(core, "_store_busy", lambda _cfg, _scope: BUSY)
    monkeypatch.setattr(core.ruleset, "peek", lambda _cfg=None: SimpleNamespace(verified_scope=scope, counts=dict,
                                                                                source_count=lambda _s: 0, community={}))
    monkeypatch.setattr(core.ruleset, "refresh_if_due", lambda _cfg: None)
    monkeypatch.setattr(core.ruleset, "ready_sample", lambda *_a, **_k: 3)
    monkeypatch.setattr(core.ruleset, "refresh_direct_community", lambda _cfg: None)
    first_load.mark_fresh(GRAPH)
    state.write("failed", context_graph_id=GRAPH, phase="snapshot-recovery-unavailable", assets=ASSETS, committed=164,
                error="SNAPSHOT_RECOVERY_FAILED: Snapshot recovery incomplete: 164/2815 committed")
    return SimpleNamespace(cfg=cfg, node=node, monkeypatch=monkeypatch, tmp=tmp_path, scope=scope)


def _sync(**given) -> int:
    return command.cmd_sync(argparse.Namespace(**{"wait": True, "timeout": 5, "require_rules": True, **given}))


def _lookup_outcome(monkeypatch) -> str:
    """What ``blackbox lookup`` and v1's threats.lookup read, for a value the store holds no row for."""
    rules = ruleset.Ruleset(context_graph_id=GRAPH)
    clean = lookup.LookupAnswer({}, lookup.CLEAN)
    monkeypatch.setattr(ruleset.Ruleset, "live_lookup", lambda self: SimpleNamespace(
        iocs=lambda _i: clean, packages=lambda _p: clean, dependencies=lambda _c: clean))
    monkeypatch.setattr(ruleset, "get", lambda config=None: rules)
    return ruleset.lookup_value("npm:not-arrived-yet@1.0.0").outcome


def test_a_sync_that_started_no_job_keeps_the_last_record_and_ends_no_first_download(machine):
    before = state.read_for_graph(GRAPH)
    assert _sync() != 0, "a waited sync said success with 164 of 2,815 assets here"
    assert machine.node.asked == 0
    assert state.read_for_graph(GRAPH) == before, "the last job's record was replaced by one that says nothing"
    assert first_load.still_loading(GRAPH), "a sync that fetched nothing ended the first download"
    assert _lookup_outcome(machine.monkeypatch) == ruleset.live.COULD_NOT_TELL


def test_the_next_sync_asks_the_node_again_and_its_covered_job_is_the_completion(machine):
    """The stall itself: after one busy sync no later one asked the node for the 2,651 missing assets."""
    _sync()
    machine.monkeypatch.setattr(core, "_store_busy", lambda _cfg, _scope: "")
    machine.monkeypatch.setattr(core.sys, "stdin", SimpleNamespace(isatty=lambda: True))
    assert _sync() == 0 and machine.node.asked == 1, "the node was never asked for the rest"
    assert not first_load.still_loading(GRAPH)
    assert sync.threat_status(machine.cfg, core.ruleset).state == "synced", "a proven complete sync does not read synced"
    assert _lookup_outcome(machine.monkeypatch) == ruleset.live.CLEAN


def _status_lines(machine, capsys, monkeypatch) -> str:
    """The two lines of ``blackbox status`` on the verified graph, with every asset that arrived compiled."""
    cli = load_blackbox("cli")
    rules = ruleset.Ruleset(context_graph_id=GRAPH)
    rules.verified_scope = machine.scope
    monkeypatch.setattr(ruleset, "verified_progress", lambda _graph: {"assets_compiled": 881, "assets_total": 881})
    capsys.readouterr()
    cli._print_verified_progress(machine.cfg, rules)
    return cli._verified_lookups_text(rules) + capsys.readouterr().out


def _next_sync_runs(machine) -> int:
    """A later sync that a person ran, with the store at rest."""
    machine.monkeypatch.setattr(core, "_store_busy", lambda _cfg, _scope: "")
    machine.monkeypatch.setattr(core.sys, "stdin", SimpleNamespace(isatty=lambda: True))
    return _sync()


def test_one_ordinary_reboot_in_the_first_download_is_recovered_and_never_called_complete(machine, monkeypatch, capsys):
    """Live on macOS (098f2ddaea): 0 subscriptions and no job after the reboot, ``loaded`` with held 0, "live"."""
    machine.node.listed, machine.node.job = [], {"state": "idle"}
    assert _sync() != 0                                           # the store is still opening: no job yet
    assert machine.node.log == [("subscribe", GRAPH, False)]
    first_load.note(GRAPH, pending=None, held=881, node="node-a")   # the meter: the node logged no pass since the boot
    said = _status_lines(machine, capsys, monkeypatch)
    assert "NOT live yet" in said and "881 of 881 assets that have arrived so far" in said, said
    assert "`blackbox sync` starts it sooner" in said, said
    assert _lookup_outcome(monkeypatch) == ruleset.live.COULD_NOT_TELL
    assert _next_sync_runs(machine) == 0 and machine.node.asked == 1
    assert not first_load.still_loading(GRAPH) and first_load._read(GRAPH)["held"] == ASSETS
    assert "NOT live" not in _status_lines(machine, capsys, monkeypatch)


@pytest.mark.parametrize("filled_in", [{"held": 0}, {"held": 881, "node": "node-a"}])
def test_a_machine_that_already_carries_the_false_completion_recovers_after_the_upgrade(machine, monkeypatch, capsys, filled_in):
    """Its two files as that build left them; the meter had filled in the node and what it held."""
    note = {"graph": GRAPH, "state": "loaded", "at": 1_000.0, "completed_by": "sync", **filled_in}
    (machine.tmp / "bb" / first_load.NOTE_NAME).write_text(json.dumps(note), encoding="utf-8")
    state.write("done", context_graph_id=GRAPH, phase="preparing-managed-sync", public_entries=0)
    machine.node.listed = []
    assert "NOT live yet" in _status_lines(machine, capsys, monkeypatch)
    assert _lookup_outcome(monkeypatch) == ruleset.live.COULD_NOT_TELL
    first_load.note(GRAPH, pending=None, held=881, node="node-a")
    assert first_load.still_loading(GRAPH), "a reading that could not tell brought the false completion back"
    assert _next_sync_runs(machine) == 0
    assert machine.node.log == [("subscribe", GRAPH, False), "job"]
    assert not first_load.still_loading(GRAPH)


def test_a_true_completion_that_a_test_build_wrote_needs_no_new_download(machine):
    """Same marker, but the sync's own record proves it by its counts: the meter's next beat settles it."""
    _node_log_says(machine, head=ASSETS, pending=0)
    state.write("done", context_graph_id=GRAPH, phase="snapshot-coverage-checked", assets=ASSETS, committed=ASSETS)
    note = {"graph": GRAPH, "state": "loaded", "at": state.time.time() + 5, "held": ASSETS, "completed_by": "sync"}
    (machine.tmp / "bb" / first_load.NOTE_NAME).write_text(json.dumps(note), encoding="utf-8")
    assert first_load.still_loading(GRAPH)
    state.note_completion(state.read_for_graph(GRAPH), dkg_home=machine.cfg.dkg_home)
    assert not first_load.still_loading(GRAPH)


def _node_log_says(machine, *, head: int, pending: int, watermark: str = "100 -> 140") -> None:
    """The node's own newest reconcile pass, as DKG 10.1.2 logs it: *head* is the graph's size on chain."""
    (machine.tmp / "node" / "daemon.log").write_text(
        f'2026-12-25 21:28:40 system x [DKGAgent] VM reconcile pass timing for "{GRAPH}": source=live processed=10 pending={pending} continue=1\n'
        f"2026-12-25 21:28:40 system x [DKGAgent] reconcile {GRAPH}: watermark {watermark} (head={head}, processed=10, reconciled=10, pending={pending})\n",
        encoding="utf-8")


def _job_covers(machine, assets: int) -> None:
    """The node's job ends complete and current over *assets* assets, all committed."""
    ask = machine.node.request

    def request(method, path, body=None, timeout=15):
        job = ask(method, path, body, timeout)
        if job.get("state") == "complete":
            job["result"].update(assets=assets, committed=assets)
        return job
    machine.node.request = request


@pytest.mark.parametrize("watermark", ["100 -> 140", "held at 9"])   # both ways the node words a pass
def test_an_automatic_sync_that_completes_far_short_of_the_graph_ends_no_first_download(machine, monkeypatch, watermark):
    """BB-221: 810 of 2,815. Whatever a job's own counts say, the node's log states the graph's size on chain."""
    _node_log_says(machine, head=ASSETS, pending=2_005, watermark=watermark)
    monkeypatch.setattr(core, "_store_busy", lambda _cfg, _scope: "")
    monkeypatch.setattr(core.sys, "stdin", SimpleNamespace(isatty=lambda: False))   # the dashboard's own sync
    _job_covers(machine, 810)
    assert _sync() != 0 and machine.node.asked == 1
    record = state.read_for_graph(GRAPH)
    assert record["status"] == "partial" and record["graph_complete"] is False, record
    assert first_load.still_loading(GRAPH) and _lookup_outcome(monkeypatch) == ruleset.live.COULD_NOT_TELL
    _job_covers(machine, ASSETS)
    assert _next_sync_runs(machine) == 0 and machine.node.asked == 2, "the next sync did not go on with the download"
    assert not first_load.still_loading(GRAPH)


@pytest.mark.parametrize("graph_size, still_arriving", [(ASSETS, True), (810, False)])
def test_a_saved_finished_record_ends_the_first_download_only_if_it_covers_the_graph(machine, monkeypatch, graph_size, still_arriving):
    """BB-221 after the upgrade: the older build's own record says "done, 810 of 810", and the dashboard reads it back
    on every beat. The node's log says how large the graph is."""
    _node_log_says(machine, head=graph_size, pending=graph_size - 810)
    (machine.tmp / "bb" / "authoritative-sync.json").write_text(json.dumps({
        "status": "done", "context_graph_id": GRAPH, "phase": "snapshot-coverage-checked", "assets": 810, "committed": 810,
        "started_at": 900.0, "updated_at": 1_000.0, "finished_at": 1_000.0, "pid": 1}), encoding="utf-8")
    (machine.tmp / "bb" / first_load.NOTE_NAME).write_text(json.dumps(
        {"graph": GRAPH, "state": "loaded", "at": 1_000.0, "held": 810, "completed_by": "sync"}), encoding="utf-8")
    for _beat in range(3):   # no count of what the node holds yet: only the saved record can speak
        meter.read_sync_meter(machine.cfg, node_reachable=False, verified_rules=0,
                              counts=meter.DownloadCountReader(start=lambda work: work(), read=lambda _cfg: None))
        assert first_load.still_loading(GRAPH) is still_arriving
    if still_arriving:
        assert _lookup_outcome(monkeypatch) == ruleset.live.COULD_NOT_TELL
        assert _next_sync_runs(machine) == 0 and machine.node.asked == 1, "the download was not gone on with"
        assert not first_load.still_loading(GRAPH)


@pytest.mark.parametrize("log", ["", "2026-12-25 23:12:33 query q-1 [DKGAgent] Shared memory query denied for unauthorized or unconfirmed context graph\n"])
def test_a_node_that_follows_nothing_is_subscribed_again_and_its_saved_881_of_881_is_no_completion(machine, monkeypatch, capsys, log):
    """Live on macOS: 881 of 2,815 held, no subscription, "881 of 881" and "done". A node that follows nothing logs no
    pass, so its log states no size to hold the saved record against: could not tell, never complete (LES-159)."""
    (machine.tmp / "node" / "daemon.log").write_text(log, encoding="utf-8")
    (machine.tmp / "bb" / "authoritative-sync.json").write_text(json.dumps({
        "status": "done", "context_graph_id": GRAPH, "phase": "snapshot-coverage-checked", "assets": 881, "committed": 881,
        "started_at": 900.0, "updated_at": 1_000.0, "finished_at": 1_000.0, "pid": 1}), encoding="utf-8")
    (machine.tmp / "bb" / first_load.NOTE_NAME).write_text(json.dumps(
        {"graph": GRAPH, "state": "loaded", "at": 1_000.0, "held": 881, "completed_by": "sync"}), encoding="utf-8")
    machine.node.listed = []
    meter.read_sync_meter(machine.cfg, node_reachable=False, verified_rules=0,
                          counts=meter.DownloadCountReader(start=lambda work: work(), read=lambda _cfg: None))
    assert first_load.still_loading(GRAPH), "a record nothing could check ended the first download"
    assert "NOT live yet" in _status_lines(machine, capsys, monkeypatch)
    assert _sync() != 0 and machine.node.log == [("subscribe", GRAPH, False)]   # the store is busy: no job yet
    assert _next_sync_runs(machine) == 0 and machine.node.log[1:] == ["job"]
    assert not first_load.still_loading(GRAPH) and state.read_for_graph(GRAPH)["committed"] == ASSETS


def test_assets_published_since_the_job_read_the_graph_do_not_undo_its_completion(machine):
    _node_log_says(machine, head=ASSETS + 20, pending=20)
    assert _next_sync_runs(machine) == 0 and not first_load.still_loading(GRAPH)


@pytest.mark.parametrize("ended", ["still running", "ended by a signal"])
def test_two_syncs_at_once_end_no_first_download(machine, ended):
    """BB-221: a second dashboard started its own sync twice beside the first one's, and was stopped each time."""
    _node_log_says(machine, head=ASSETS, pending=2_005)
    if ended == "still running":
        with managed_node._managed_sync_lock() as acquired:
            assert acquired
            state.write("running", context_graph_id=GRAPH, phase="recovering-core-snapshot", assets=ASSETS, committed=810)
            during = state.read_for_graph(GRAPH)
            assert _sync() != 0
            assert machine.node.log == [] and state.read_for_graph(GRAPH) == during, "the second sync wrote over the first's record"
    else:
        path = machine.tmp / "bb" / "authoritative-sync.json"
        left = {**json.loads(path.read_text(encoding="utf-8")), "status": "running", "phase": "preparing-managed-sync", "pid": 2 ** 22 + 7}
        path.write_text(json.dumps(left), encoding="utf-8")
    assert _sync() != 0                                  # the first dashboard's next sync: the store is busy, no job
    assert state.read_for_graph(GRAPH)["status"] != "done"
    assert first_load.still_loading(GRAPH)
    first_load.note(GRAPH, pending=2_005, held=810, node="node-a")
    assert first_load.still_loading(GRAPH) and _lookup_outcome(machine.monkeypatch) == ruleset.live.COULD_NOT_TELL


def core_fails(_why: str):
    raise core.DkgError("the node stopped answering")


LOST = [[], [{"id": GRAPH, "subscribed": False}]]


@pytest.mark.parametrize("listed", LOST)
@pytest.mark.parametrize("busy", [BUSY, ""])
def test_a_node_that_lost_its_subscription_is_subscribed_again_before_any_job(machine, listed, busy):
    machine.node.listed = listed
    machine.monkeypatch.setattr(core, "_store_busy", lambda _cfg, _scope: busy)
    machine.monkeypatch.setattr(core.sys, "stdin", SimpleNamespace(isatty=lambda: True))
    _sync()
    assert machine.node.log == [("subscribe", GRAPH, False)] + ([] if busy else ["job"])
    _sync()
    assert [entry for entry in machine.node.log if entry != "job"] == [("subscribe", GRAPH, False)], "asked every sync"


def test_a_whole_graph_whose_subscription_was_lost_is_subscribed_again_with_the_shared_memory_it_had(machine):
    """No job has a reason to start there, so nothing else would ever bring the subscription back."""
    first_load.note(GRAPH, pending=0, held=ASSETS)
    state.write("done", context_graph_id=GRAPH, phase="snapshot-coverage-checked", assets=ASSETS, committed=ASSETS)
    membership = load_blackbox("community.membership")
    machine.monkeypatch.setattr(membership, "READINESS", SimpleNamespace(shared_memory_added=lambda graph: graph == GRAPH))
    machine.node.listed = []
    assert _sync() == 0
    assert machine.node.log == [("subscribe", GRAPH, True)]


@pytest.fixture
def empty(machine):
    """A machine whose node was restarted before the first asset arrived: it holds nothing, its store is idle."""
    machine.scope.ready, machine.scope.assertion_graphs, machine.scope.store_url = False, frozenset(), "http://127.0.0.1:1"
    machine.monkeypatch.setattr(core, "_store_busy", lambda _cfg, _scope: "")
    return machine


def test_a_node_that_holds_nothing_and_lists_the_graph_as_not_followed_is_subscribed_before_its_job(empty):
    empty.node.listed = [{"id": GRAPH, "subscribed": False}]
    assert _sync() == 0, "the node's job was refused: the first download never starts"
    assert empty.node.log == [("subscribe", GRAPH, False), "job"]


def test_a_lookup_on_a_node_that_holds_nothing_could_not_tell_without_the_installers_mark(empty):
    (empty.tmp / "bb" / first_load.NOTE_NAME).unlink()
    empty.node.listed = None                                  # nothing can be restored, and the job goes unanswered
    empty.monkeypatch.setattr(core, "_start", lambda _c, _p, why: core_fails(why()))
    _sync()
    rules = ruleset.Ruleset(context_graph_id=GRAPH)
    rules.verified_scope = empty.scope
    empty.monkeypatch.setattr(ruleset, "get", lambda config=None: rules)
    assert ruleset.lookup_value("npm:not-arrived-yet@1.0.0").outcome == ruleset.live.COULD_NOT_TELL


@pytest.mark.parametrize("case", ["still subscribed", "listing unreadable", "fresh node", "job running"])
def test_nothing_is_subscribed_without_proof_of_a_loss_or_under_a_running_job(machine, case):
    machine.node.listed = {"still subscribed": machine.node.listed, "listing unreadable": None}.get(case, [])
    if case == "fresh node":
        machine.scope.ready = False
    if case == "job running":
        machine.node.job = {"id": "job-0", "state": "running", "request": core._payload(machine.cfg)}
    _sync(wait=case != "job running")
    assert [entry for entry in machine.node.log if entry != "job"] == []


def test_a_first_sync_that_started_no_job_is_unfinished_not_done(machine):
    (machine.tmp / "bb" / "authoritative-sync.json").unlink()
    _sync()
    assert state.read_for_graph(GRAPH)["status"] == "partial"
    assert first_load.still_loading(GRAPH)


def test_on_a_whole_graph_a_sync_with_nothing_to_do_still_succeeds_and_keeps_when_it_last_finished(machine):
    state.write("done", context_graph_id=GRAPH, phase="snapshot-coverage-checked", assets=ASSETS, committed=ASSETS)
    before = state.read_for_graph(GRAPH)
    assert not first_load.still_loading(GRAPH)
    assert _sync() == 0
    assert state.read_for_graph(GRAPH) == before


def test_assets_the_last_job_left_are_still_a_reason_for_the_next_job(machine):
    """The managed sync's own "running" record must not hide "the last job committed N of M" from the job rule."""
    first_load.note(GRAPH, pending=0, held=ASSETS)
    machine.monkeypatch.setattr(core, "_store_busy", lambda _cfg, _scope: "")
    machine.monkeypatch.setattr(core.sys, "stdin", SimpleNamespace(isatty=lambda: True))
    _sync()
    assert machine.node.asked == 1


@pytest.mark.parametrize("record", [{}, {"phase": "preparing-managed-sync"}, {"assets": ASSETS}, {"committed": 164},
                                    {"assets": 0, "committed": 0}, {"assets": ASSETS, "committed": 164}])
def test_a_done_record_that_proves_no_coverage_ends_no_first_download(machine, record):
    """An absent count is could-not-tell, never complete; older builds wrote such "done" records."""
    state.write("done", context_graph_id=GRAPH, **record)
    assert first_load.still_loading(GRAPH)


@pytest.fixture
def v1(tmp_path, monkeypatch):
    return build_v1(tmp_path, monkeypatch)


@pytest.mark.parametrize("ran", [{"ok": True, "busy": False}, {"ok": True, "busy": True}])
def test_the_engines_sync_job_is_not_done_while_the_first_download_is_arriving(v1, monkeypatch, ran):
    """``sync --wait`` follows this job, and its "done" is what the person was told after 10 seconds."""
    cfg = v1.app.state.wiring.config()
    graph = cfg.context_graph_id
    front = load_blackbox("engine.facade")
    monkeypatch.setattr(sync, "run_once", lambda *_a, **_k: dict(ran))
    monkeypatch.setattr(front, "SYNC_WATCH_STEP_SECONDS", 0.0)

    def work(kind, job, **_kw):
        return job()
    book = SimpleNamespace(start=work, report=lambda *_a: None)
    engine = SimpleNamespace(jobs=book)
    monkeypatch.setattr(load_blackbox("kernel.config"), "load_blackbox_config", lambda *a, **k: cfg)
    first_load.note(graph, pending=2_651, held=164)
    assert front.Engine.start_sync(engine) == "graph_unavailable"
    first_load.note(graph, pending=0, held=ASSETS)
    assert front.Engine.start_sync(engine) is None


def test_v1s_lookup_says_could_not_tell_after_a_sync_that_did_nothing(v1, monkeypatch):
    """Both SDKs' ``threats.lookup`` read this route: 503 graph_unavailable, never found=false."""
    graph = v1.app.state.wiring.config().context_graph_id
    first_load.note(graph, pending=2_651, held=164)
    state.write("done", context_graph_id=graph, phase="preparing-managed-sync")   # what the managed sync wrote
    rules = ruleset.Ruleset(context_graph_id=graph)
    clean = lookup.LookupAnswer({}, lookup.CLEAN)
    monkeypatch.setattr(ruleset.Ruleset, "live_lookup", lambda self: SimpleNamespace(dependencies=lambda _c: clean))
    monkeypatch.setattr(ruleset, "get", lambda config=None: rules)
    as_agent(v1)
    answer = v1.client.get("/api/v1/threats/lookup", params={"value": "npm:not-arrived-yet@1.0.0"})
    assert answer.status_code == 503 and "could not tell" in answer.text, answer.text


def test_the_person_is_told_the_first_download_is_still_arriving(machine, monkeypatch, capsys):
    monkeypatch.setattr(person, "_engine_is_an_ancestor", lambda: False)
    sdk = load_blackbox("kernel.bundled_sdk")
    job = SimpleNamespace(id="job_1", state="failed", error_code="graph_unavailable")
    monkeypatch.setattr(sdk, "connect", lambda **_: SimpleNamespace(running=True, scope="owner",
                                                                    threats=SimpleNamespace(sync=lambda: job)))
    monkeypatch.setattr(load_blackbox("kernel.config"), "load_blackbox_config", lambda *a, **k: machine.cfg)
    assert person.person_sync(argparse.Namespace(wait=True, timeout=5, require_rules=False)) == 1
    said = capsys.readouterr().out
    assert "not finished" in said and "first" in said and "failed" not in said and "done" not in said


def test_the_person_is_told_the_engines_sync_subscribed_the_node_again(machine, monkeypatch, capsys):
    """Live on 1.10.0: the engine's child said it to a pipe nobody read, so the person never saw it."""
    machine.node.listed = []

    def engine_runs_the_sync():   # its child's output never reaches this terminal
        _sync()
        capsys.readouterr()
        return SimpleNamespace(id="job_1", state="failed", error_code="graph_unavailable")
    monkeypatch.setattr(person, "_engine_is_an_ancestor", lambda: False)
    monkeypatch.setattr(load_blackbox("kernel.bundled_sdk"), "connect", lambda **_: SimpleNamespace(
        running=True, scope="owner", threats=SimpleNamespace(sync=engine_runs_the_sync)))
    monkeypatch.setattr(load_blackbox("kernel.config"), "load_blackbox_config", lambda *a, **k: machine.cfg)
    person.person_sync(argparse.Namespace(wait=True, timeout=5, require_rules=False))
    assert capsys.readouterr().out.count("subscribed again") == 1
    person.person_sync(argparse.Namespace(wait=True, timeout=5, require_rules=False))   # still followed: nothing to say
    assert "subscribed again" not in capsys.readouterr().out


def test_the_persons_timeout_ends_the_wait_on_the_engines_job(machine, monkeypatch, capsys):
    """Live on 1.10.0: ``--timeout 30`` had not returned after 55 s; it was followed two minutes past its end."""
    clock = SimpleNamespace(now=0.0)

    def still_running(_job_id):
        clock.now += 2.0
        return job
    job = SimpleNamespace(id="job_1", state="running", error_code=None)
    monkeypatch.setattr(person, "_engine_is_an_ancestor", lambda: False)
    monkeypatch.setattr(person, "POLL_SECONDS", 0.0)
    monkeypatch.setattr(person, "time", SimpleNamespace(monotonic=lambda: clock.now, time=lambda: clock.now))
    monkeypatch.setattr(load_blackbox("kernel.bundled_sdk"), "connect", lambda **_: SimpleNamespace(
        running=True, scope="owner", threats=SimpleNamespace(sync=lambda: job), jobs=SimpleNamespace(get=still_running)))
    assert person.person_sync(argparse.Namespace(wait=True, timeout=30, require_rules=False)) == 1
    assert clock.now <= 32, f"waited {clock.now:.0f} s for --timeout 30"
    assert "still running in the engine" in capsys.readouterr().out


@pytest.mark.parametrize("arriving", [True, False])
@pytest.mark.parametrize("surface", ["status", "dashboard"])
def test_health_says_a_first_download_that_is_not_complete(machine, monkeypatch, capsys, surface, arriving):
    if not arriving:
        first_load.note(GRAPH, pending=0, held=ASSETS)
    state.write("running", context_graph_id=GRAPH, phase="recovering-core-snapshot")
    rules = ruleset.Ruleset(context_graph_id=GRAPH)
    rules.dependency["npm:known-bad@1.0.0"] = {"identifier": "npm:known-bad@1.0.0", "source": "public"}
    monkeypatch.setattr(ruleset, "peek", lambda _cfg=None: rules)
    if surface == "status":
        load_blackbox("cli")._print_health(machine.cfg, rules, machine.node, False)
        said = capsys.readouterr().out
    else:
        monkeypatch.setattr(load_blackbox("engine").Wiring, "settings_now", staticmethod(lambda _settings=None: machine.cfg))
        monkeypatch.setattr(ruleset, "pulse", lambda _cfg: None)
        items, _ = load_blackbox("dashboard.operator_health").reading(lambda _cfg: None, lambda _cfg: False)
        said = " ".join(item.message for item in items)
    assert ("first download is not complete" in said) is arriving, said
