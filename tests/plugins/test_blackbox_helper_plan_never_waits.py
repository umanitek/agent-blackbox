"""The root helper's network plan never waits for the threat graph (BB-373).

On a macOS VM whose graph was still catching up, the helper got no plan for 16 minutes and then for 5: a remote
lock, a blocked address and SSH lockdown were accepted by the page and never reached the firewall. The plan was built
inside the helper's request, which waited for three graph readings: the verified lists' read (up to 250 s, while the
helper gives up after 120 s), the saved rules' reload and the sync meter's node question.

Contracts (the real dashboard app, the helper's signed request):
- with any one of the three stuck, the plan answers, holds the person's lock, and says the graph's lists are not whole
  (``keep_verified``), so the helper keeps the ones it applied;
- the plan carries the graph's lists once they were read, and goes on carrying them while the next reading is stuck.
And of the reading itself (``plan_graph.PlanGraph``): one at a time, not again before it is due, and one that fails
keeps the lists but never calls them the whole graph; a stuck one never holds the dashboard's exit
(LES-PENDING-e2d16b: a thread pool's worker would).
"""

from __future__ import annotations

import os
import queue
import subprocess
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest
from _blackbox_loader import load_blackbox
from _v1_app import build_v1

from tests.waiting import wait_until

KEY = bytes([7]) * 32
PLAN = "/api/v1/helper/plans/network"
#: A deadline, not a delay: only a plan that waits for the graph ever takes this long.
ANSWER_SECONDS = 8.0
GRAPH = "did:dkg:context-graph:0x01/agent-blackbox-vm/_verifiable_memory/asset-1"
_nonces = iter(range(1, 10_000))


@pytest.fixture()
def v1(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("HERMES_HOME", str(tmp_path / "hermes"))
    app = build_v1(tmp_path, monkeypatch)
    app.link = load_blackbox("shields.helper_link")   # the copy the app loaded (LES-PENDING-c7e5f0)
    path = app.link.key_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(KEY)
    mode = load_blackbox("shields.network.mode")
    monkeypatch.setattr(mode, "current", lambda: mode.build(enabled=True, protections=(mode.DNS, mode.FIREWALL, mode.SSH_LOCKDOWN)))
    load_blackbox("shields.network.protect.remote_lock").update({"lock": True})
    routes = load_blackbox("dashboard.shields_routes.api_routes")   # the process's one reading: a new one per test
    monkeypatch.setattr(routes, "_PLAN_GRAPH", type(routes._PLAN_GRAPH)(lambda: routes.ruleset.network_indicators(),
                                                                       lambda: routes.sync_meter.current_state()))
    return app


@pytest.fixture()
def gate():
    """What a stuck graph reading waits on; opened at the end, so no thread outlives its test."""
    opened = threading.Event()
    yield opened
    opened.set()


def _ask(v1) -> dict:
    """The helper's plan request; fails when no answer came within :data:`ANSWER_SECONDS`."""
    nonce, stamp, answers = f"{next(_nonces):032x}", int(time.time()), queue.Queue()
    headers = {v1.link.HELPER_SIGNATURE_HEADER: v1.link.sign_plan_request(KEY, "GET", PLAN, stamp, nonce),
               v1.link.HELPER_TIMESTAMP_HEADER: str(stamp), v1.link.HELPER_NONCE_HEADER: nonce}
    threading.Thread(target=lambda: answers.put(v1.client.get(f"{PLAN}?nonce={nonce}", headers=headers)), daemon=True).start()
    try:
        answer = answers.get(timeout=ANSWER_SECONDS)
    except queue.Empty:
        pytest.fail("the helper got no plan: it waits for the threat graph")
    assert answer.status_code == 200, answer.text
    return answer.json()


def _graph_in_scope(monkeypatch, select) -> None:
    """One confirmed asset in the verified scope, whose store answers with *select*."""
    scope = load_blackbox("ruleset.live.scope").VerifiedScope(
        context_graph_id="0x01/agent-blackbox-vm", store_url="http://127.0.0.1:1", assertion_graphs=frozenset({GRAPH}))
    monkeypatch.setattr(load_blackbox("ruleset"), "peek", lambda _config=None: SimpleNamespace(verified_scope=scope))
    lists = load_blackbox("ruleset.live.network_lists")
    lists.forget()
    monkeypatch.setattr(lists, "StoreClient", lambda _url, timeout=None: SimpleNamespace(select=select))


def _listed(_sparql, timeout=None):
    row = {"t": {"value": "urn:t:1"}, "type": {"value": "domain"}, "value": {"value": "evil.example"}}
    return SimpleNamespace(known=True, rows=[row], reason="")


def _stuck_list_read(monkeypatch, gate) -> None:
    _graph_in_scope(monkeypatch, lambda _sparql, timeout=None: gate.wait() and SimpleNamespace(known=False, rows=None, reason="busy"))


def _stuck_rules_reload(monkeypatch, gate) -> None:
    cache = load_blackbox("ruleset.refresh_cycle")._memory
    monkeypatch.setattr(cache, "_stamp", lambda: gate.wait() and None)


def _stuck_sync_meter(monkeypatch, gate) -> None:
    monkeypatch.setattr(load_blackbox("dashboard.sync_meter")._READER, "handler", lambda: gate.wait() and {"state": "syncing"})


@pytest.mark.parametrize("stuck", [_stuck_list_read, _stuck_rules_reload, _stuck_sync_meter])
def test_the_persons_lock_reaches_the_helper_while_the_graph_can_not_be_read(v1, gate, monkeypatch, stuck):
    stuck(monkeypatch, gate)
    plan = _ask(v1)
    assert plan["remote"]["lock"] is True and plan["ssh"]["lockdown"] is True
    # A first install: no list was ever read. The empty lists go out as "keep yours and add these", with DNS Shield and
    # the firewall on, which is what the helper never clears a list for (helper/src/plan.rs, ``Plan::keep_from``).
    assert plan["graph_ready"] is False and plan["dns"]["enabled"] is True and plan["firewall"]["enabled"] is True
    assert plan["dns"]["verified"] == plan["firewall"]["ips"] == plan["firewall"]["endpoints"] == []
    assert (plan["graph_complete"], plan["keep_verified"]) == (False, True), "the helper keeps the lists it applied"


def test_the_plan_carries_the_lists_once_read_and_keeps_them_while_the_next_reading_is_stuck(v1, gate, monkeypatch):
    monkeypatch.setattr(load_blackbox("dashboard.sync_meter")._READER, "handler", lambda: {"state": "synced"})
    _graph_in_scope(monkeypatch, _listed)
    plan = wait_until(lambda: (found := _ask(v1))["dns"]["verified"] and found, what="the plan carries the graph's lists")
    assert plan["dns"]["verified"] == ["evil.example"] and plan["keep_verified"] is False
    monkeypatch.setattr(load_blackbox("dashboard.shields_routes.plan_graph"), "READ_EVERY_SECONDS", 0.0)   # due at once
    _stuck_sync_meter(monkeypatch, gate)
    assert [_ask(v1)["dns"]["verified"] for _ in range(2)] == [["evil.example"]] * 2


# ------------------------------------------------------------------ the reading itself


class _Clock:
    now = 100.0

    def __call__(self) -> float:
        return self.now


def _reading(lists, state, clock):
    return load_blackbox("dashboard.shields_routes.plan_graph").PlanGraph(lists, state, clock=clock)


def test_one_reading_runs_at_a_time_and_the_next_only_when_it_is_due(gate):
    clock, reads = _Clock(), []
    every = load_blackbox("dashboard.shields_routes.plan_graph").READ_EVERY_SECONDS
    graph = _reading(lambda: reads.append(1) or (gate.wait() and "lists"), lambda: "synced", clock)
    assert [graph.now().lists for _ in range(3)] == [None] * 3
    clock.now += 10 * every   # long overdue, but the first is still running
    graph.now()
    gate.set()
    wait_until(lambda: graph.now().lists == "lists", what="the first reading")
    assert len(reads) == 1 and graph.now().synced is True
    clock.now += every + 1
    graph.now()
    wait_until(lambda: len(reads) == 2, what="the due reading")


def test_a_reading_that_fails_keeps_the_lists_but_never_calls_them_the_whole_graph():
    clock, broken = _Clock(), threading.Event()

    def lists():
        if broken.is_set():
            raise OSError("store away")
        return "lists"

    graph = _reading(lists, lambda: "synced", clock)
    wait_until(lambda: graph.now().synced, what="the first reading")
    broken.set()
    clock.now += 1000.0
    wait_until(lambda: not graph.now().synced, what="the failed reading")
    assert graph.now().lists == "lists"


#: Starts a reading that never ends, then leaves as a stopping dashboard does.
_LEAVES_WHILE_READING = """
import threading
from plugins.blackbox.dashboard.shields_routes.plan_graph import PlanGraph
started = threading.Event()
graph = PlanGraph(lambda: started.set() or threading.Event().wait(), lambda: "synced")
assert graph.now().lists is None and started.wait(30)
print("leaving", flush=True)
"""


def test_a_stuck_reading_never_holds_the_dashboards_exit():
    root = Path(__file__).resolve().parents[2]
    done = subprocess.run([sys.executable, "-c", _LEAVES_WHILE_READING], cwd=root, env={**os.environ, "PYTHONPATH": str(root)},
                          capture_output=True, text=True, encoding="utf-8", timeout=60, check=False)
    assert (done.returncode, done.stdout.strip()) == (0, "leaving"), done.stderr
