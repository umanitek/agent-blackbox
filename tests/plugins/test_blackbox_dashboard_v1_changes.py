"""``/api/v1`` permissions, asks and held changes on the real dashboard app, judged by the real approvals judge and
held in the real store (engine SDK P4b; ``engine/asks.py``, ``engine/changes.py``, ``v1_routes/change_handlers.py``).

Contracts:
- a tightening change applies at once; a loosening one answers 428 with an Approval held in ``approvals.STORE``
  (the dashboard's one store, so the person confirms it in the same dialogs). ``approvals.get`` reads it waiting,
  then approved; the SAME change sent again applies ONCE, and a third send is held again;
- a body that is not its record (an unknown field, a value the record does not allow) is refused 400
  ``invalid_request`` with words, and nothing is applied;
- an agent sees only its own permissions and asks; its ask names the process from the connection (a ``pid`` in the
  body is refused), and a capability that is not on "ask" answers 400, never a fake ask;
- the answer ``deny`` applies at once as the shield's ``keep-blocked``; ``once`` is held like any loosening;
- a refused held change reads ``denied``; a gone one ``expired``;
- the settings read the saved mode and the notification policy's four switches (503 while the settings are still
  being read, never a guessed mode); Audit is held, then applied once and read back; a notification change keeps
  the policy's other parts; protecting an agent applies at once, stopping is held, an unknown agent is 404.
The shield writes are faked (they would sync agent homes); the judge and the store are real.
"""

from __future__ import annotations

import pytest
from _blackbox_loader import load_blackbox
from _v1_app import as_agent, as_plain_program, build_v1


@pytest.fixture()
def v1(tmp_path, monkeypatch):
    return build_v1(tmp_path, monkeypatch)


def _owner(v1):
    as_plain_program(v1)
    return {"X-Blackbox-Token": v1.bearer}


def _fake_writes(monkeypatch):
    shields = load_blackbox("shields")
    written = []
    monkeypatch.setattr(shields, "set_permission", lambda body: written.append(("set", dict(body))) or {"ok": True})
    monkeypatch.setattr(shields, "answer_permission", lambda body: written.append(("answer", dict(body))) or {"ok": True})
    return written


def test_a_tightening_applies_and_a_loosening_is_held_until_approved_then_applies_once(v1, monkeypatch):
    written, approvals = _fake_writes(monkeypatch), load_blackbox("approvals")
    headers = _owner(v1)
    tighter = v1.client.post("/api/v1/permissions", headers=headers,
                             json={"capability": "docker", "mode": "block", "agents": ["codex"]})
    assert tighter.status_code == 200 and tighter.json()["items"] == [
        {"capability": "docker", "mode": "block", "agent": "codex", "project": None}]
    looser = {"capability": "docker", "mode": "allow", "agents": ["codex"]}
    held = v1.client.post("/api/v1/permissions", headers=headers, json=looser)
    assert held.status_code == 428 and held.json()["approval"]["state"] == "waiting"
    approval_id = held.json()["approval"]["id"]
    assert approval_id in {each.id for each in approvals.STORE.waiting()}
    assert [row["id"] for row in v1.client.get("/api/v1/approvals", headers=headers).json()["items"]] == [approval_id]
    assert written == [("set", {"permission": "docker", "mode": "block", "agents": ["codex"]})]
    assert approvals.STORE.approve_confirmed(approval_id)   # the person confirmed it with their password
    assert v1.client.get(f"/api/v1/approvals/{approval_id}", headers=headers).json()["state"] == "approved"
    assert v1.client.post("/api/v1/permissions", headers=headers, json=looser).status_code == 200
    assert written[-1] == ("set", {"permission": "docker", "mode": "allow", "agents": ["codex"]})
    assert v1.client.post("/api/v1/permissions", headers=headers, json=looser).status_code == 428   # used once
    assert v1.client.get(f"/api/v1/approvals/{approval_id}", headers=headers).json()["state"] == "expired"


def test_a_body_that_is_not_its_record_is_refused_and_nothing_applies(v1, monkeypatch):
    written = _fake_writes(monkeypatch)
    headers = _owner(v1)
    for body, words in (({"capability": "docker", "mode": "sideways"}, "mode is one of"),
                        ({"capability": "docker", "mode": "block", "extra": 1}, "no field extra"),
                        ({"mode": "block"}, "needs capability"),
                        ({"capability": "docker", "mode": "block", "agents": "codex"}, "agents is a list")):
        refused = v1.client.post("/api/v1/permissions", headers=headers, json=body)
        assert refused.status_code == 400, body
        assert refused.json()["error"]["code"] == "invalid_request" and words in refused.json()["error"]["message"]
    assert written == []


def test_an_agent_sees_its_own_and_asks_from_its_own_process(v1, monkeypatch):
    shields = load_blackbox("shields")
    viewed, opened = [], []
    front = shields.front
    monkeypatch.setattr(front, "permission_modes", lambda agent=None, project=None: viewed.append(agent) or (
        front.PermissionMode("docker", "ask"),))
    monkeypatch.setattr(front, "open_asks", lambda: (
        front.OpenAsk("r-1", "codex", "docker", "build", 5.0, "Codex wants", "codex:mine"),
        front.OpenAsk("r-2", "claude-code", "docker", "x", 6.0, instance="claude-code:x"),
        front.OpenAsk("r-4", "codex", "docker", "y", 8.0, instance="codex:another")))
    monkeypatch.setattr(load_blackbox("agent_hooks"), "instance_of", lambda agent, pid: "codex:mine")   # U1
    # The project is where the agent was started (security 9: the ask named none), never a folder the body names.
    monkeypatch.setattr(load_blackbox("agent_hooks"), "launch_folder", lambda pid, agent: "/Users/me/shop")
    monkeypatch.setattr(shields, "request_permission", lambda capability, agent, what, pid=0, folder="", instance="":
                        opened.append((capability, agent, what, pid, folder, instance)) or front.OpenAsk(
                            "r-3", agent, capability, what, 7.0))
    as_agent(v1, "codex")
    assert v1.client.get("/api/v1/permissions", params={"agent": "claude-code"}).json()["items"] == [
        {"capability": "docker", "mode": "ask", "agent": "codex", "project": None}] and viewed == ["codex"]
    assert [row["id"] for row in v1.client.get("/api/v1/asks").json()["items"]] == ["r-1"]
    ask = v1.client.post("/api/v1/asks", json={"capability": "docker", "what": "build the image"}).json()
    assert (ask["id"], ask["agent"], ask["state"]) == ("r-3", "codex", "waiting")
    assert opened == [("docker", "codex", "build the image", 4242, "/Users/me/shop", "codex:mine")]   # the connection's
    assert v1.client.post("/api/v1/asks", json={"capability": "docker", "pid": 1}).status_code == 400
    monkeypatch.setattr(shields, "request_permission", lambda *a, **k: None)
    not_asked = v1.client.post("/api/v1/asks", json={"capability": "docker", "what": "x"})
    assert not_asked.status_code == 400 and "not asked for" in not_asked.json()["error"]["message"]


def test_deny_applies_at_once_and_once_is_held_like_any_loosening(v1, monkeypatch):
    written = _fake_writes(monkeypatch)
    requests = load_blackbox("shields.files.sandbox.permissions.requests")
    opened = requests.raise_request("docker", "codex", "inst-1", "/work", "build the image", pid=7)
    headers = _owner(v1)
    assert [row["id"] for row in v1.client.get("/api/v1/asks", headers=headers).json()["items"]] == [opened.id]
    once = v1.client.post(f"/api/v1/asks/{opened.id}/answer", headers=headers, json={"answer": "once"})
    assert once.status_code == 428 and "Let" in once.json()["approval"]["summary"] and written == []
    denied = v1.client.post(f"/api/v1/asks/{opened.id}/answer", headers=headers, json={"answer": "deny"})
    assert denied.status_code == 200 and denied.json()["state"] == "denied"
    assert written == [("answer", {"id": opened.id, "choice": "keep-blocked"})]
    assert v1.client.post("/api/v1/asks/r-none/answer", headers=headers, json={"answer": "deny"}).status_code == 404


def test_a_refused_held_change_reads_denied():
    approvals = load_blackbox("approvals")
    store = approvals.Approvals()
    store._key = b"k" * 32   # paired (tests may reach the store's internals)
    held = store.hold("/api/settings", b'{"mode":"audit"}', ["Switch to Audit"])
    assert store.answer(held.id, False, approvals.sign(store._key, approvals.answer_message("deny", held)),
                        caller=approvals.Caller("", enforced=False))   # the pin is its own test
    assert store.denied(held.id) and store.get(held.id) is None and not store.denied("other")


def test_the_settings_read_back_and_audit_is_held_then_applied_once(v1):
    approvals = load_blackbox("approvals")
    headers = _owner(v1)
    assert v1.client.post("/api/v1/settings", headers=headers, json={"mode": "block"}).status_code == 200
    read = v1.client.get("/api/v1/settings", headers=headers).json()
    assert read["mode"] == "block" and read["notifications"] == {
        "enabled": True, "security": True, "lifecycle": False, "digest": False, "watched": True, "details": False,
        "quiet_hours": "", "per_minute": 6, "muted_agents": [], "digest_minutes": 0}   # the whole policy (DEC-298)
    held = v1.client.post("/api/v1/settings", headers=headers, json={"mode": "audit"})
    assert held.status_code == 428 and v1.client.get("/api/v1/settings", headers=headers).json()["mode"] == "block"
    assert approvals.STORE.approve_confirmed(held.json()["approval"]["id"])
    applied = v1.client.post("/api/v1/settings", headers=headers, json={"mode": "audit"})
    assert applied.status_code == 200 and applied.json()["mode"] == "audit"
    assert v1.client.get("/api/v1/settings", headers=headers).json()["mode"] == "audit"


def test_a_notification_change_keeps_the_rest_and_security_off_is_held(v1):
    notify = load_blackbox("notify")
    settings = load_blackbox("kernel.settings")
    assert settings.write_settings({"notifications": {**notify.read_policy().as_json(), "quiet_hours": "22:00-07:00"}})["ok"]
    headers = _owner(v1)
    on = {"enabled": True, "security": True, "lifecycle": True, "digest": False}
    answer = v1.client.post("/api/v1/settings", headers=headers, json={"notifications": on}).json()["notifications"]
    assert {key: answer[key] for key in on} == on and answer["quiet_hours"] == "22:00-07:00"
    assert notify.read_policy().quiet_hours == "22:00-07:00"   # what v1 does not name is kept
    off = v1.client.post("/api/v1/settings", headers=headers, json={"notifications": {**on, "security": False}})
    assert off.status_code == 428 and notify.read_policy().security is True


def test_settings_still_being_read_answer_503_never_a_guessed_mode(v1, monkeypatch):
    settings = load_blackbox("kernel.settings")
    monkeypatch.setattr(settings, "read_settings", lambda: {"mode": "starting", "starting": True})
    answer = v1.client.get("/api/v1/settings", headers=_owner(v1))
    assert answer.status_code == 503 and answer.json()["error"]["code"] == "engine_starting"   # starting, not broken


def test_protecting_an_agent_applies_and_stopping_is_held(v1, monkeypatch):
    attach = load_blackbox("attach")
    applied = []
    monkeypatch.setattr(attach, "agents", lambda: [{"kind": "hermes", "target": "/nowhere/.hermes", "protected": False,
                                                    "available": True}])
    monkeypatch.setattr(attach, "apply_switches", lambda wanted: applied.append(list(wanted)) or [{"ok": True}])
    headers = _owner(v1)
    agent_id = v1.client.get("/api/v1/agents", headers=headers).json()["items"][0]["id"]
    on = v1.client.post(f"/api/v1/agents/{agent_id}/protection", headers=headers, json={"on": True})
    assert on.status_code == 200 and on.json()["protected"] is True and len(applied) == 1
    off = v1.client.post(f"/api/v1/agents/{agent_id}/protection", headers=headers, json={"on": False})
    assert off.status_code == 428 and "Stop protecting" in off.json()["approval"]["summary"] and len(applied) == 1
    assert v1.client.post("/api/v1/agents/nobody/protection", headers=headers, json={"on": True}).status_code == 404


def test_blackbox_approves_from_the_terminal_only_with_roots_proof(v1, monkeypatch):
    """``approvals.challenge`` / ``approvals.confirm`` (``blackbox approve`` on v1): the held change is approved only
    when root wrote the one-time challenge; without it protection stays on (403 approval_denied)."""
    approvals = load_blackbox("approvals")
    headers = _owner(v1)
    assert v1.client.post("/api/v1/settings", headers=headers, json={"mode": "block"}).status_code == 200
    held = v1.client.post("/api/v1/settings", headers=headers, json={"mode": "audit"}).json()["approval"]
    assert held["reasons"] and held["summary"] == "; ".join(held["reasons"])
    challenge = v1.client.post(f"/api/v1/approvals/{held['id']}/challenge", headers=headers).json()
    assert challenge["nonce"] and challenge["folder"] == str(approvals.terminal.ROOT_FOLDER)
    written = {}
    monkeypatch.setattr(approvals.terminal, "proved", lambda folder, rid, nonce: written.get(rid) == nonce)
    refused = v1.client.post(f"/api/v1/approvals/{held['id']}/confirm", headers=headers)
    assert refused.status_code == 403 and refused.json()["error"]["code"] == "approval_denied"
    again = v1.client.post(f"/api/v1/approvals/{held['id']}/challenge", headers=headers).json()   # FIX-0608 retry
    written[held["id"]] = again["nonce"]
    confirmed = v1.client.post(f"/api/v1/approvals/{held['id']}/confirm", headers=headers)
    assert confirmed.status_code == 200 and confirmed.json()["state"] == "approved"
    unknown = v1.client.post("/api/v1/approvals/nothing/challenge", headers=headers)
    assert unknown.status_code == 409 and unknown.json()["error"]["code"] == "approval_expired"
    as_agent(v1)
    assert v1.client.post(f"/api/v1/approvals/{held['id']}/challenge").status_code == 403


def test_a_stop_is_held_for_the_person_and_a_start_applies_at_once(v1):
    """``protection.set``: the person's Stop (FIX-0617) through v1, judged as the dashboard's own."""
    approvals = load_blackbox("approvals")
    headers = _owner(v1)
    assert v1.client.get("/api/v1/protection", headers=headers).json() == {"stopped": False, "since": None}
    held = v1.client.post("/api/v1/protection", headers=headers, json={"stopped": True})
    assert held.status_code == 428 and v1.client.get("/api/v1/protection", headers=headers).json()["stopped"] is False
    assert approvals.STORE.approve_confirmed(held.json()["approval"]["id"])
    stopped = v1.client.post("/api/v1/protection", headers=headers, json={"stopped": True}).json()
    assert stopped["stopped"] is True and stopped["since"]
    started = v1.client.post("/api/v1/protection", headers=headers, json={"stopped": False})
    assert started.status_code == 200 and started.json() == {"stopped": False, "since": None}
    assert v1.client.post("/api/v1/protection", headers=headers, json={"stopped": "yes"}).status_code == 400


def test_accepting_a_smaller_listing_is_always_held(v1, monkeypatch):
    approvals, ruleset = load_blackbox("approvals"), load_blackbox("ruleset")
    monkeypatch.setattr(ruleset.live.asset_listing, "accept_all",
                        lambda: type("Done", (), {"accepted": 3, "still_listed": 1})())
    headers = _owner(v1)
    held = v1.client.post("/api/v1/threats/accept-listing", headers=headers)
    assert held.status_code == 428 and held.json()["approval"]["reasons"]
    assert approvals.STORE.approve_confirmed(held.json()["approval"]["id"])
    assert v1.client.post("/api/v1/threats/accept-listing", headers=headers).json() == {"accepted": 3, "still_listed": 1}
