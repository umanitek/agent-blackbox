"""macOS: the companion app's pin refuses a program that another can steer (security sweep of the 1.10 line,
finding 4, the engine's half; the key-replacement rule is a separate change).

* ``DYLD_LIBRARY_PATH`` and ``DYLD_FRAMEWORK_PATH`` load code into a program as ``DYLD_INSERT_LIBRARIES`` does (a
  library or framework found first in a folder the caller names), so they are injection variables too: a pinned app
  started with one is "automated", never the companion (``agent_hooks.observe.asker``).
* An app signed with ``get-task-allow``, ``disable-library-validation`` or ``allow-dyld-environment-variables`` lets
  another program change its running code: it is never pinned, and never holds a pin
  (``kernel.code_signing.pinned``).
* The pinned app itself, signed by an older build without the hardened runtime, is refused with "update the companion
  app" (the person's next step), and NOT recorded as the HIGH "another program" alarm: it is the person's own app,
  out of date (the security review's condition for shipping the runtime requirement in 1.10.0).
"""

from __future__ import annotations

import pytest

from plugins.blackbox.agent_hooks.observe import asker

PID, LEADER = 812, 1


@pytest.mark.parametrize("name", ["DYLD_LIBRARY_PATH", "DYLD_FRAMEWORK_PATH", "DYLD_INSERT_LIBRARIES"])
def test_a_program_started_with_a_loader_variable_is_automated(monkeypatch, name):
    monkeypatch.setattr(asker.platform, "process_variable", lambda pid, variable: "/tmp/agent" if (pid, variable) == (PID, name) else "")
    monkeypatch.setattr(asker.os, "getsid", lambda pid: LEADER)
    assert asker.automation_of([PID], []) == name


@pytest.mark.parametrize("name", ["DYLD_LIBRARY_PATH", "DYLD_FRAMEWORK_PATH"])
def test_a_loader_variable_the_login_session_set_itself_is_the_persons(monkeypatch, name):
    monkeypatch.setattr(asker.platform, "process_variable", lambda pid, variable: "/opt/lib" if variable == name else "")
    monkeypatch.setattr(asker.os, "getsid", lambda pid: LEADER)
    assert asker.automation_of([PID], []) == ""


# -- the pinned app, signed without the hardened runtime: "update", never the alarm --------------------------------

APP = "/Applications/Companion.app"
KEY = bytes([5] * 32)
FRESH = bytes([6] * 32)
STARTED = 1_700_000_000.5


@pytest.fixture()
def outdated(tmp_path, monkeypatch):
    """The v1 app with a paired store whose pin check finds the pinned app built without the hardened runtime."""
    from _blackbox_loader import load_blackbox
    from _v1_app import build_v1
    v1 = build_v1(tmp_path, monkeypatch)
    approvals = load_blackbox("approvals")
    monkeypatch.setattr(load_blackbox("agent_hooks"), "process_started", lambda pid: STARTED)

    class OutdatedStandIn(approvals.CompanionPin):
        def caller(self, program, pid=0, started=None, started_of=None):
            return approvals.Caller(program or "", True, None, False, outdated=bool(program))

    store = approvals.Approvals(companion=OutdatedStandIn())
    v1.alarms = []
    store.companion.alarm = lambda program, why: v1.alarms.append(program)
    store._key = KEY   # paired (tests may reach the store's internals)
    monkeypatch.setattr(approvals, "STORE", store)
    v1.approvals, v1.store = approvals, store
    v1.caller["asker"] = v1.asker(pid=4243, program=APP + "/Contents/MacOS/Companion", signer="", agent="", read=True,
                                  started=STARTED)
    v1.headers = {"X-Blackbox-Token": v1.bearer}
    return v1


def test_the_outdated_app_is_refused_with_update_the_companion_app_and_no_alarm(outdated):
    approvals = outdated.approvals
    caller = approvals.Caller(APP, True, None, False, outdated=True)
    assert not outdated.store.pair(FRESH.hex(), caller=caller)
    assert outdated.store.hold_pair(FRESH.hex(), caller=caller) is None
    assert not outdated.store.answer("any", True, "proof", caller=caller)
    assert outdated.alarms == [] and "update the companion app" in approvals.UPDATE_THE_APP.lower()


def test_v1_tells_the_outdated_app_to_update_on_pairing(outdated):
    answer = outdated.client.post("/api/v1/pairing", headers=outdated.headers, json={"key": FRESH.hex()})
    assert answer.status_code == 403 and "update the companion app" in answer.text.lower(), answer.text
    assert outdated.alarms == []


def test_v1_tells_the_outdated_app_to_update_on_an_answer(outdated):
    held = outdated.client.post("/api/v1/permissions", headers=outdated.headers,
                                json={"capability": "docker", "mode": "allow", "agents": ["codex"]})
    assert held.status_code == 428
    record = held.json()["approval"]
    answer = outdated.client.post(f"/api/v1/approvals/{record['id']}/answer", headers=outdated.headers,
                                  json={"approve": True, "proof": "0" * 64})
    assert answer.status_code == 403 and "update the companion app" in answer.text.lower(), answer.text
    assert outdated.alarms == []


def test_the_older_pairing_route_tells_the_outdated_app_to_update(outdated, monkeypatch):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    from plugins.blackbox.dashboard import approval_routes
    from plugins.blackbox.approvals import Approvals, Caller, CompanionPin

    class OutdatedStandIn(CompanionPin):
        def caller(self, program, pid=0, started=None, started_of=None):
            return Caller(program or "", True, None, False, outdated=True)

    store, alarms = Approvals(companion=OutdatedStandIn()), []
    store._key = KEY
    app = FastAPI()
    approval_routes.register(app, store=store)
    store.companion.alarm = lambda program, why: alarms.append(program)   # after register (it sets the HIGH record)
    monkeypatch.setattr(approval_routes, "_caller", lambda request, store: store.companion.caller(APP))
    client = TestClient(app)
    for path, body in (("/api/companion/approvals/pair", {"key": FRESH.hex()}),
                       ("/api/companion/approvals/answer", {"id": "any", "approve": True, "proof": "x"})):
        answer = client.post(path, json=body)
        assert answer.status_code == 403 and "update the companion app" in answer.text.lower(), (path, answer.text)
    assert alarms == []


def test_a_fresh_key_from_the_outdated_app_is_never_held_for_the_person_even_with_an_identity(outdated):
    """Security review CH1: a hold for the person is refused for an outdated app the same way pairing is, whatever
    identity the strategy read for it, so the person is never asked to confirm a build that can not be trusted."""
    approvals = outdated.approvals
    identity = approvals.companion.code_signing.pinned.PinnedApp("com.example.companion", "a" * 64, "b" * 40)
    caller = approvals.Caller(APP, True, identity, False, outdated=True)
    assert outdated.store.hold_pair(FRESH.hex(), caller=caller) is None
    assert outdated.store.waiting() == [] and outdated.alarms == []
