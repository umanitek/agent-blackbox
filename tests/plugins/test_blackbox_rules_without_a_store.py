"""Rules saved while the store's read front was away are compiled again once it answers (upgrade from 1.9.2, 2026-12-28).

Measured on macOS after a successful upgrade: the saved rules listed 40 verified assets and no store address, so no
package, domain, address or wallet was looked up, and the schedule did not mend it. The saved file comes in two shapes:
1.9.2's, due only an hour after its compile (the fixture is a file 1.9.2's own code wrote), and 1.10's, whose early
due time passed with nobody reading it. Nothing runs here but the dashboard's beat: no agent, no page, no sync.

The front, its node proof, the beat, the refresh, the saved file and its reader are the real ones; the store behind the
front answers with a real SPARQL engine, and the node's own query API answers nothing.
"""

from __future__ import annotations

import http.server
import json
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from plugins.blackbox import ruleset
from plugins.blackbox.kernel import heavy_job, store
from plugins.blackbox.kernel.config import BlackboxConfig
from plugins.blackbox.kernel.store import identity
from plugins.blackbox.ruleset import compiler, disk_cache, live, pulse_beat, refresh_cycle
from plugins.blackbox.sync import read_front, state as sync_state
from tests.plugins.test_blackbox_live_lookup import CG, GRAPHS, PART_A, PART_B
from tests.plugins.test_blackbox_live_lookup_store_tamper import WATCHED, _quiet_and_fresh, _RealStore  # _quiet_and_fresh: autouse
from tests.plugins.test_blackbox_read_front_recompile import _SparqlHandler
from tests.waiting import wait_until

pytest.importorskip("rdflib")

FIXTURES = Path(__file__).parent / "fixtures" / "saved_rules"
SAVED_BY_1_9_2 = FIXTURES / "front-away-1.9.2.json"
#: The sync's record and the heavy-job mark of a machine shut down in the middle of its sync, as they were on its disk.
SYNC_CUT_OFF = FIXTURES / "sync-cut-off"


@pytest.fixture
def machine(monkeypatch, tmp_path):
    """An idle machine whose read front is in service but not running, with a beat clock the test moves."""
    dkg = tmp_path / "dkg"
    dkg.mkdir()
    monkeypatch.setenv("BLACKBOX_DKG_HOME", str(dkg))
    (dkg / identity.TOKEN_FILE).write_text("node-token-for-the-test\n", encoding="utf-8")
    backing = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _SparqlHandler)
    backing.engine, backing.engine_lock, backing.daemon_threads = _RealStore(GRAPHS), threading.Lock(), True
    threading.Thread(target=backing.serve_forever, daemon=True).start()
    store_url = f"http://127.0.0.1:{backing.server_address[1]}/query"

    def front(port: int):
        return read_front.ReadFront(port, upstream=lambda: store_url, prove=lambda nonce: store.node_proof(dkg, nonce))
    first = front(0)
    first.start()
    port = first.port
    first.stop()
    read_front.enable(port)

    node = SimpleNamespace(status=lambda timeout=None: {"storeUrl": store_url}, subscribe_context_graph=lambda graph, **_: {},
                           query=lambda *_a, on_error=None, **_k: on_error)
    monkeypatch.setattr(pulse_beat.DkgClient, "for_config", classmethod(lambda _cls, _cfg: node))
    monkeypatch.setattr(pulse_beat.community.PULSE, "due", lambda _interval: False)   # the community's own beat is not tested
    monkeypatch.setattr(live.lookup, "RETRY_AFTER_SECONDS", 0.0)
    monkeypatch.setattr(refresh_cycle, "_memory", refresh_cycle._new_memory())
    clock = SimpleNamespace(now=1000.0)
    beat = pulse_beat.StoreReturn(clock=lambda: clock.now)
    monkeypatch.setattr(pulse_beat, "_store_return", beat)
    compiles: list[float] = []
    real_refresh = refresh_cycle.refresh
    monkeypatch.setattr(refresh_cycle, "refresh", lambda *a, **k: (compiles.append(clock.now), real_refresh(*a, **k))[1])
    state = SimpleNamespace(cfg=BlackboxConfig(context_graph_id=CG, dkg_home=str(dkg)), node=node, clock=clock, compiles=compiles,
                            front=None)

    def start_front() -> None:
        state.front = front(port)
        state.front.start()

    def let_pass(seconds: float) -> None:
        """The dashboard's beat every 20 s for *seconds*, each attempt it starts finished before the next."""
        for _ in range(int(seconds // 20)):
            clock.now += 20
            ruleset.pulse(state.cfg)
            wait_until(lambda: not beat._running, timeout=30)
    state.start_front, state.let_pass = start_front, let_pass
    yield state
    if state.front:
        state.front.stop()
    backing.shutdown()
    backing.server_close()


def _saved_by_1_9_2(machine) -> None:
    disk_cache._cache_path().parent.mkdir(parents=True, exist_ok=True)
    shutil.copy(SAVED_BY_1_9_2, disk_cache._cache_path())
    saved = json.loads(disk_cache._cache_path().read_text(encoding="utf-8"))
    saved["synced_at"] = time.time() - 60   # compiled a minute ago: by its own schedule the next refresh is an hour away
    disk_cache._cache_path().write_text(json.dumps(saved), encoding="utf-8")
    assert disk_cache._read_cache().refresh_due(3600) > time.time() + 3000


def _saved_by_1_10(machine) -> None:
    """Compiled, scheduled and written by today's code while the front is away; its due time passed 20 minutes ago."""
    known = live.VerifiedScope.from_json(json.loads(SAVED_BY_1_9_2.read_text(encoding="utf-8"))["verified_scope"])
    scope = live.refresh_scope(machine.node, CG, previous=known, confirmed=[PART_A, PART_B], suppressed=set(), revoked=set())
    rules = compiler.Ruleset(context_graph_id=CG, verified_scope=scope)
    rules.synced_at = time.time() - 1320
    refresh_cycle._schedule_next_refresh(rules, machine.cfg, False)
    assert rules.refresh_due_at, "1.10 asks for an early refresh"
    rules.refresh_due_at -= 1320
    disk_cache._write_cache(rules)


both_versions = pytest.mark.parametrize("save", [_saved_by_1_9_2, _saved_by_1_10], ids=["1.9.2", "1.10"])


@both_versions
def test_lookups_are_live_within_three_minutes_of_the_front_answering(machine, save):
    save(machine)
    machine.let_pass(60)
    before = disk_cache._read_cache()
    assert before.verified_scope.store_url == "" and before.dependency_rules([WATCHED]).outcome == live.COULD_NOT_TELL

    machine.start_front()
    machine.let_pass(180)

    saved = disk_cache._read_cache()   # what every other process, an agent's hook too, reads
    assert saved.verified_scope.ready and saved.dependency_rules([WATCHED]).outcome == live.HIT
    assert not live.HEALTH.reload().degraded
    assert len(machine.compiles) == 1


def test_a_snapshot_job_loading_the_store_does_not_hold_it_back(machine):
    _saved_by_1_10(machine)
    heavy_job.write("a DKG snapshot job")
    machine.start_front()
    machine.let_pass(60)
    assert disk_cache._read_cache().verified_scope.ready


@both_versions
def test_a_sync_cut_off_by_a_shutdown_does_not_hold_it_back(machine, save):
    """The machine this was found on: a sync recorded as running whose process is gone, and its heavy-job mark still
    standing for a quarter of an hour. Only the process id and the mark's end are set for this run."""
    save(machine)
    home = disk_cache._cache_path().parent
    gone = subprocess.Popen([sys.executable, "-c", ""])
    gone.wait()
    record = json.loads((SYNC_CUT_OFF / "authoritative-sync.json").read_text(encoding="utf-8"))
    mark = json.loads((SYNC_CUT_OFF / "heavy-job.json").read_text(encoding="utf-8"))
    assert record["status"] == "running" and mark["until"] - record["updated_at"] > 800
    (home / "authoritative-sync.json").write_text(json.dumps({**record, "pid": gone.pid}), encoding="utf-8")
    (home / "heavy-job.json").write_text(json.dumps({**mark, "until": time.time() + 900}), encoding="utf-8")
    assert sync_state._path() == home / "authoritative-sync.json" and heavy_job.running() == "a DKG snapshot job"

    machine.start_front()
    machine.let_pass(60)

    saved = disk_cache._read_cache()
    assert saved.verified_scope.ready and saved.dependency_rules([WATCHED]).outcome == live.HIT
    assert heavy_job.running(), "the mark still stands: the rules did not wait for it"


@both_versions
def test_a_front_that_stays_away_never_makes_it_compile(machine, save):
    save(machine)
    machine.let_pass(3600)
    assert machine.compiles == []


def test_a_store_lost_again_during_each_compile_is_compiled_at_most_every_two_minutes(machine, monkeypatch):
    _saved_by_1_10(machine)
    machine.start_front()
    monkeypatch.setattr(live.scope, "reader_endpoint", lambda _status: store.ReaderEndpoint("", "away again"))
    machine.let_pass(1200)
    gaps = [later - earlier for earlier, later in zip(machine.compiles, machine.compiles[1:])]
    assert machine.compiles and min(gaps) >= pulse_beat.STORE_RETURN_COMPILE_GAP_SECONDS
