"""``POST /api/v1/approvals/{id}/answer``: the paired companion app answers a held change through v1 (S4 piece 4).

Contracts (DEC-317, DEC-314):
- a held Approval names its change and carries what an answer signs: ``route`` and ``body_sha256``, so the app
  computes ``HMAC-SHA256(key, "<approve|deny>:<id>:<route>:<body_sha256>")`` from the record alone;
- the pinned app's answer approves (then the same change applies once) or denies it;
- the same proof from any other program is refused 403 ``not_authorized`` and recorded through the pin's alarm,
  and the change keeps waiting; a proof that does not fit the paired key is refused the same way;
- an agent can not answer (the route is the owner's); an unknown change is 404; one already answered is 409;
- the Python client's call is ``test_blackbox_sdk_namespaces.py``'s, the TypeScript one's its typecheck.
The signature check is a stand-in (the real one is ``test_blackbox_code_signing_pinned.py``); the store, the judge
and the v1 app are real.
"""

from __future__ import annotations

import hashlib
import hmac

import pytest
from _blackbox_loader import load_blackbox
from _v1_app import as_agent, build_v1

KEY = bytes([5] * 32)
APP = "/Applications/Companion.app"
LOOSER = {"capability": "docker", "mode": "allow", "agents": ["codex"]}
STARTED = 1_700_000_000.5


@pytest.fixture()
def v1(tmp_path, monkeypatch):
    v1 = build_v1(tmp_path, monkeypatch)
    approvals, shields = load_blackbox("approvals"), load_blackbox("shields")
    monkeypatch.setattr(shields, "set_permission", lambda body: {"ok": True})
    alarms, asked = [], []
    monkeypatch.setattr(load_blackbox("agent_hooks"), "process_started", lambda pid: STARTED)

    class PinnedStandIn(approvals.CompanionPin):
        def caller(self, program, pid=0, started=None, started_of=None):
            asked.append((program, pid, started, started_of(pid) if started_of else None))
            return approvals.Caller(program or "", True, None, program == APP if program else None)

    store = approvals.Approvals(companion=PinnedStandIn())
    store.companion.alarm = lambda program, why: alarms.append(program)
    store._key = KEY   # paired (tests may reach the store's internals)
    monkeypatch.setattr(approvals, "STORE", store)
    v1.alarms, v1.asked = alarms, asked
    return v1


def _from(v1, program):
    v1.caller["asker"] = v1.asker(pid=4243, program=program, signer="", agent="", read=True, started=STARTED)
    return {"X-Blackbox-Token": v1.bearer}


def _held(v1):
    held = v1.client.post("/api/v1/permissions", headers=_from(v1, "/usr/bin/python3"), json=LOOSER)
    assert held.status_code == 428
    return held.json()["approval"]


def _proof(record, verb="approve", key=KEY):
    message = f"{verb}:{record['id']}:{record['route']}:{record['body_sha256']}"
    return hmac.new(key, message.encode("utf-8"), hashlib.sha256).hexdigest()


def test_a_held_approval_names_its_change_and_what_an_answer_signs(v1):
    record = _held(v1)
    assert record["route"] and len(record["body_sha256"]) == 64
    read = v1.client.get(f"/api/v1/approvals/{record['id']}", headers=_from(v1, APP + "/Contents/MacOS/Companion")).json()
    assert (read["route"], read["body_sha256"]) == (record["route"], record["body_sha256"])


def test_the_pinned_apps_answer_approves_and_the_change_then_applies_once(v1):
    record = _held(v1)
    headers = _from(v1, APP + "/Contents/MacOS/Companion")
    answered = v1.client.post(f"/api/v1/approvals/{record['id']}/answer", headers=headers,
                              json={"approve": True, "proof": _proof(record)})
    assert answered.status_code == 200 and answered.json()["state"] == "approved"
    assert v1.client.post("/api/v1/permissions", headers=headers, json=LOOSER).status_code == 200
    assert v1.alarms == []


def test_the_answer_is_checked_by_the_asking_process_its_pid_and_start_time(v1):
    """The security review, AO1: the running process is judged, never only a path."""
    record = _held(v1)
    v1.client.post(f"/api/v1/approvals/{record['id']}/answer", headers=_from(v1, APP + "/Contents/MacOS/Companion"),
                   json={"approve": True, "proof": _proof(record)})
    assert v1.asked == [(APP, 4243, STARTED, STARTED)]


@pytest.mark.parametrize("driven", [{"automated": "--remote-debugging-port"}, {"scope": "agent-claude-code.scope"},
                                    {"agent": "claude-code"}, {"read": False}])
def test_an_app_process_an_agent_drives_or_runs_can_not_answer(v1, driven):
    """The engine owner's review of S4 piece 4: the answer route judged the app's process more loosely than the pairing
    route (an automated app, or one in an agent's scope, passed). Both now use ONE check of the app's process."""
    record = _held(v1)
    fields = {"pid": 4243, "program": APP + "/Contents/MacOS/Companion", "signer": "", "agent": "", "read": True, **driven}
    v1.caller["asker"] = v1.asker(**fields)
    answered = v1.client.post(f"/api/v1/approvals/{record['id']}/answer", headers={"X-Blackbox-Token": v1.bearer},
                              json={"approve": True, "proof": _proof(record)})
    assert answered.status_code == (401 if driven == {"read": False} else 403)   # unplaced: no credential at all
    assert load_blackbox("approvals").STORE.state(record["id"]) == "waiting"


def test_the_answer_and_the_pairing_route_check_the_app_through_one_function():
    from plugins.blackbox.dashboard import approval_routes
    from plugins.blackbox.dashboard.v1_routes import change_handlers
    assert change_handlers.companion_caller is approval_routes.companion_caller


def test_the_pinned_apps_no_denies_it(v1):
    record = _held(v1)
    answered = v1.client.post(f"/api/v1/approvals/{record['id']}/answer", headers=_from(v1, APP + "/Contents/MacOS/Companion"),
                              json={"approve": False, "proof": _proof(record, "deny")})
    assert answered.status_code == 200 and answered.json()["state"] == "denied"


@pytest.mark.parametrize("program, key", [("/usr/bin/python3", KEY), (APP + "/Contents/MacOS/Companion", bytes([6] * 32))])
def test_another_program_or_another_key_is_refused_and_the_change_keeps_waiting(v1, program, key):
    """A program that stole the app's key makes a valid proof: the program, not the proof, gives it away."""
    record = _held(v1)
    headers = _from(v1, program)
    refused = v1.client.post(f"/api/v1/approvals/{record['id']}/answer", headers=headers,
                             json={"approve": True, "proof": _proof(record, key=key)})
    assert refused.status_code == 403 and refused.json()["error"]["code"] == "not_authorized"
    assert v1.client.get(f"/api/v1/approvals/{record['id']}", headers=headers).json()["state"] == "waiting"
    assert v1.alarms == (["/usr/bin/python3"] if program == "/usr/bin/python3" else [])


def test_an_agent_can_not_answer(v1):
    record = _held(v1)
    as_agent(v1)
    refused = v1.client.post(f"/api/v1/approvals/{record['id']}/answer", json={"approve": True, "proof": _proof(record)},
                             headers={"X-Blackbox-Token": v1.bearer})
    assert refused.status_code == 403
    assert load_blackbox("approvals").STORE.state(record["id"]) == "waiting"


def test_an_unknown_change_is_404_and_an_answered_one_409(v1):
    headers = _from(v1, APP + "/Contents/MacOS/Companion")
    unknown = v1.client.post("/api/v1/approvals/" + "0" * 24 + "/answer", headers=headers, json={"approve": True, "proof": "00"})
    assert unknown.status_code == 404
    record = _held(v1)
    headers = _from(v1, APP + "/Contents/MacOS/Companion")
    body = {"approve": True, "proof": _proof(record)}
    assert v1.client.post(f"/api/v1/approvals/{record['id']}/answer", headers=headers, json=body).status_code == 200
    assert v1.client.post(f"/api/v1/approvals/{record['id']}/answer", headers=headers, json=body).status_code == 409



def test_a_change_answered_meanwhile_is_409_already_answered_not_403(v1, monkeypatch):
    """Review FOLLOW: the handler read the change's state, then the gate answered. When another answer won in between,
    the gate's plain refusal came back as 403 "the proof does not fit". It now tells the state the change is in."""
    record = _held(v1)
    store = load_blackbox("approvals").STORE
    real = store.answer

    def another_answer_first(request_id, approve, proof, *, caller):
        assert real(request_id, approve, proof, caller=caller)   # the other answer wins the race
        return real(request_id, approve, proof, caller=caller)  # this one finds it answered
    monkeypatch.setattr(store, "answer", another_answer_first)
    answered = v1.client.post(f"/api/v1/approvals/{record['id']}/answer", headers=_from(v1, APP + "/Contents/MacOS/Companion"),
                              json={"approve": True, "proof": _proof(record)})
    assert answered.status_code == 409 and answered.json()["error"]["code"] == "invalid_request", answered.json()


def test_a_proof_out_of_ascii_is_refused_403_never_a_500(v1):
    """BB-150: the store compared the body's proof as it came, and ``compare_digest`` raised on a character outside
    ASCII, so this answered 500. Every proof is now compared as bytes (``kernel.secret_compare``)."""
    record = _held(v1)
    answered = v1.client.post(f"/api/v1/approvals/{record['id']}/answer", headers=_from(v1, APP + "/Contents/MacOS/Companion"),
                              json={"approve": True, "proof": "é" * 64})
    assert answered.status_code == 403 and answered.json()["error"]["code"] == "not_authorized"
    assert load_blackbox("approvals").STORE.state(record["id"]) == "waiting"
