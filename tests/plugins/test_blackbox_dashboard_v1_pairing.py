"""``GET`` / ``POST /api/v1/pairing``: the companion app reads whether it is paired, and pairs its key, through v1.

The app's waiting list (``approvals.waiting``) needs what the old companion route gave beside it: whether a key
is paired, and whether the person can confirm here (the system's own dialog) or in a terminal. And the app must
be able to pair its key on v1, so that it needs no old route at all.

Contracts:
- ``approvals.pairing`` answers ``paired``, ``confirm_here`` and ``confirm_in_terminal``, and ``paired`` follows the
  store;
- ``approvals.pair``: a first key is HELD for the person (428, an Approval that ``approvals.waiting`` lists), never
  paired on the program's word; a new key proved with the key in force pairs at once (200, ``paired`` true); a
  proof that does not fit is refused 403 ``not_authorized``, and nothing is held;
- the asking process is judged by the ONE companion check the old route and ``approvals.answer`` use: a process
  an agent started, drives or scopes, or one that could not be read, pairs nothing and holds nothing;
- an agent can not read or pair (both routes are the owner's);
- a route the real engine answers 428 on is one the contract says may hold (``may_hold``): its spec lists the 428 and
  both FakeEngines hold it (``test_blackbox_sdk_fakes_contract.py`` holds every ``may_hold`` route), so a client written
  from the spec, or tested on a fake, meets the hold the engine really gives.
The pin is a stand-in that pins nothing (``enforced`` False), so the store's own rule decides: the key in force's
proof, or the person's confirmation. The pinned rules are ``test_blackbox_approvals_companion_pin.py``'s.
"""

from __future__ import annotations

import pytest
from _blackbox_loader import load_blackbox
from _v1_app import as_agent, build_v1

KEY, NEW = bytes([5] * 32), bytes([7] * 32)
APP = "/Applications/Companion.app/Contents/MacOS/Companion"
STARTED = 1_700_000_000.5


@pytest.fixture()
def v1(tmp_path, monkeypatch):
    v1 = build_v1(tmp_path, monkeypatch)
    approvals = load_blackbox("approvals")
    monkeypatch.setattr(load_blackbox("agent_hooks"), "process_started", lambda pid: STARTED)

    class NothingPinned(approvals.CompanionPin):
        def caller(self, program, pid=0, started=None, started_of=None):
            return approvals.Caller(program or "", False)

    store = approvals.Approvals(companion=NothingPinned())
    monkeypatch.setattr(approvals, "STORE", store)
    v1.store = store
    return v1


def _from(v1, program=APP, **driven):
    fields = {"pid": 4243, "program": program, "signer": "", "agent": "", "read": True, "started": STARTED, **driven}
    v1.caller["asker"] = v1.asker(**fields)
    return {"X-Blackbox-Token": v1.bearer}


def _pair_proof(current: bytes, new: bytes) -> str:
    approvals = load_blackbox("approvals")
    return approvals.sign(current, approvals.pair_message(new.hex()))


def test_the_pairing_status_says_whether_a_key_is_paired_and_where_the_person_confirms(v1):
    status = v1.client.get("/api/v1/pairing", headers=_from(v1))
    assert status.status_code == 200
    body = status.json()
    assert body["paired"] is False and isinstance(body["confirm_here"], bool) and isinstance(body["confirm_in_terminal"], bool)
    v1.store._key = KEY   # paired (tests may reach the store's internals)
    assert v1.client.get("/api/v1/pairing", headers=_from(v1)).json()["paired"] is True


def test_a_first_key_is_held_for_the_person_and_listed_as_waiting(v1):
    held = v1.client.post("/api/v1/pairing", headers=_from(v1), json={"key": KEY.hex()})
    assert held.status_code == 428
    record = held.json()["approval"]
    assert record["state"] == "waiting" and record["reasons"]
    assert v1.store.paired() is False
    waiting = v1.client.get("/api/v1/approvals", headers=_from(v1)).json()["items"]
    assert [item["id"] for item in waiting] == [record["id"]]


def test_the_contract_says_the_pairing_it_holds_may_hold(v1):
    """The engine holds a first key (428 above), so ``approvals.pair``'s row says it may hold and its spec answers 428:
    a row without it gave clients and both fakes a route that could never be held."""
    contract = load_blackbox("engine.contract")
    assert v1.client.post("/api/v1/pairing", headers=_from(v1), json={"key": KEY.hex()}).status_code == 428
    row = next(route for route in contract.ROUTES if route.operation == "approvals.pair")
    assert row.may_hold is True
    assert "428" in contract.openapi_document()["paths"][row.path][row.method.lower()]["responses"]


def test_a_new_key_proved_with_the_key_in_force_pairs_at_once(v1):
    v1.store._key = KEY
    paired = v1.client.post("/api/v1/pairing", headers=_from(v1), json={"key": NEW.hex(), "proof": _pair_proof(KEY, NEW)})
    assert paired.status_code == 200 and paired.json()["paired"] is True
    assert v1.store._key == NEW


def test_a_proof_that_does_not_fit_pairs_nothing_and_holds_nothing(v1):
    v1.store._key = KEY
    refused = v1.client.post("/api/v1/pairing", headers=_from(v1), json={"key": NEW.hex(), "proof": _pair_proof(NEW, NEW)})
    assert refused.status_code == 403 and refused.json()["error"]["code"] == "not_authorized"
    assert v1.store._key == KEY and not v1.store.waiting()


@pytest.mark.parametrize("driven", [{"automated": "--remote-debugging-port"}, {"scope": "agent-claude-code.scope"},
                                    {"agent": "claude-code"}, {"read": False}])
def test_an_app_process_an_agent_drives_or_runs_pairs_nothing_and_holds_nothing(v1, driven):
    refused = v1.client.post("/api/v1/pairing", headers=_from(v1, **driven), json={"key": KEY.hex()})
    assert refused.status_code == (401 if driven == {"read": False} else 403)   # unplaced: no credential at all
    assert v1.store.paired() is False and not v1.store.waiting()


def test_an_agent_can_not_read_or_pair(v1):
    as_agent(v1)
    assert v1.client.get("/api/v1/pairing").status_code == 403
    assert v1.client.post("/api/v1/pairing", json={"key": KEY.hex()}).status_code == 403
    assert not v1.store.waiting()
