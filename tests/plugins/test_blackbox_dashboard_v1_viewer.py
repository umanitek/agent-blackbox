"""The dashboard's read-only view reads the engine's v1 API through a viewer key, and nothing more (BB-137, DEC-332).

The read-only view (the web demo's guest view) is a proxy that refuses ``/api/session`` and, until now, injected the
person's own change token on the GETs it forwards. v1 knew only the owner, an agent and an unidentified caller, so
every screen moved onto v1 drew nothing there. Contracts (the design and its security review):
- the dashboard writes a viewer key, derived one way from the change token, to ``$BLACKBOX_HOME/dashboard-viewer.key``
  (0600, rewritten with the change token at each start), refused to agents as the change key is (one place list,
  LES-137); it is never the owner's bearer;
- a request carrying it from a plain program is a VIEWER: answered only on the routes listed for the view (each a
  reduced record), refused ``read_only_view`` on every write, held change and approval, and ``scope_refused`` on
  every other read; a route not listed is closed to the view;
- presented by an agent's process it is that agent's (no escalation); by a process whose ancestry can not be read,
  an unidentified caller;
- what the view reads holds no folder, session, project, working folder, config home, command, path-like fact, rule
  id, evidence, matched text, tool input, prompt text, or a title with an indicator filled in;
- the old routes take the viewer key on the GETs they list for the view, from a plain program (so the proxy needs no
  owner token), and refuse it on a change (the whole old-route walk: test_blackbox_dashboard_viewer_old_routes.py,
  security review AS1).
"""

from __future__ import annotations

import json
import os
import re
import stat

import pytest
from _blackbox_loader import load_blackbox
from _v1_app import BOUND_PORT, as_agent, as_plain_program, build_v1

#: The routes the read-only view may read (the reviewed list; widening it is a reviewed change to this test).
VIEWER_ROUTES = {"shields.list", "shields.get", "shields.events", "protection.get", "shields.network.freeze",
                 "shields.network.lists", "shields.additions", "shields.addition",   # an add-on's, only through its reduction (DEC-346)
                 "threats.status", "health.get", "agents.list", "agents.coverage", "agents.connected",
                 "agents.attach_coverage", "agents.instances", "agents.unprotected", "findings.recent", "findings.get"}
MARK = "MARKER-viewer-7d1f"


@pytest.fixture()
def v1(tmp_path, monkeypatch):
    return build_v1(tmp_path, monkeypatch)


def _viewer_key(v1) -> str:
    return load_blackbox("engine").viewer_token(v1.token)


def _as_viewer(v1):
    as_plain_program(v1)
    return {"X-Blackbox-Token": _viewer_key(v1)}


# -- the key -------------------------------------------------------------------------------------------------------

def test_the_viewer_key_is_written_owner_only_beside_the_change_key_and_is_never_the_bearer(v1):
    viewer_file = v1.home / "dashboard-viewer.key"
    assert not viewer_file.exists()   # create_app alone writes nothing (G2)
    v1.routes.publish(v1.app, BOUND_PORT)
    key = viewer_file.read_text(encoding="utf-8").strip()
    assert key == _viewer_key(v1) and stat.S_IMODE(os.stat(viewer_file).st_mode) == 0o600
    assert key not in (v1.token, v1.bearer) and re.fullmatch(r"[0-9a-f]{64}", key)


def test_an_agents_read_of_the_viewer_key_is_refused_as_the_change_keys_is(v1):
    v1.routes.publish(v1.app, BOUND_PORT)
    guard = load_blackbox("guard")
    for name in ("dashboard-change.key", "dashboard-viewer.key"):
        verdict = guard.tool_call_verdict(tool_name="read_file", args={"path": str(v1.home / name)}, cwd=str(v1.home))
        assert verdict["blocked"], (name, verdict)


# -- who presents it -----------------------------------------------------------------------------------------------

def test_a_plain_program_with_the_viewer_key_reads_the_cards_and_changes_nothing(v1):
    headers = _as_viewer(v1)
    assert v1.client.get("/api/v1/shields", headers=headers).status_code == 200
    answer = v1.client.post("/api/v1/protection", headers=headers, json={"mode": "audit"})
    assert answer.status_code == 403 and answer.json()["error"]["code"] == "read_only_view"


def test_the_viewer_key_from_an_agents_process_is_that_agents_and_from_an_unreadable_one_unidentified(v1):
    headers = {"X-Blackbox-Token": _viewer_key(v1)}
    as_agent(v1)
    assert v1.client.get("/api/v1/shields", headers=headers).status_code == 403   # an agent reads no shield card
    v1.caller["asker"] = v1.asker(pid=4244, program="/usr/bin/python3", signer="", agent="", read=False)
    assert v1.client.get("/api/v1/shields", headers=headers).status_code == 401


def test_a_wrong_key_is_unidentified(v1):
    as_plain_program(v1)
    assert v1.client.get("/api/v1/shields", headers={"X-Blackbox-Token": "0" * 64}).status_code == 401


# -- every route ---------------------------------------------------------------------------------------------------

def _routes():
    return load_blackbox("engine.contract.routes").ROUTES


def test_the_view_is_listed_on_exactly_the_reviewed_routes():
    viewer = load_blackbox("engine.contract.routes").VIEWER
    listed = {route.operation for route in _routes() if viewer in route.scopes}
    assert listed == VIEWER_ROUTES
    assert all(route.method == "GET" and not route.changes for route in _routes() if route.operation in VIEWER_ROUTES)


@pytest.mark.parametrize("route", _routes(), ids=lambda route: route.operation)
def test_every_route_answers_the_view_as_listed(v1, route):
    headers = _as_viewer(v1)
    path = re.sub(r"\{[^}]+\}", "x", route.path)
    answer = v1.client.request(route.method, path, headers=headers, json={} if route.method != "GET" else None)
    if route.operation in VIEWER_ROUTES:
        assert answer.status_code not in (401, 403), (route.operation, answer.text)
        return
    code = answer.json()["error"]["code"]
    expected = "read_only_view" if route.method != "GET" or route.changes or route.may_hold else "scope_refused"
    assert answer.status_code == 403 and code == expected, (route.operation, answer.status_code, code)


# -- what the view reads -------------------------------------------------------------------------------------------

def test_findings_reach_the_view_without_anything_that_names_a_place_a_command_or_the_person(v1):
    audit = load_blackbox("audit")
    audit.record(event="pre_tool_call", detail={"session_id": f"s-{MARK}", "tool_name": "terminal", "cwd": f"/w/{MARK}",
                                                "workspace": f"/w/{MARK}",
                                                "context": {"turns": [{"role": "user", "text": MARK}], "input": MARK}},
                 findings=[{"identifier": "ioc:domain:evil.example", "category": "ioc", "severity": "high",
                            "title": f"a listed domain: {MARK}.example", "evidence": f"curl {MARK}", "matched": MARK,
                            "fields": {"host": MARK}, "workspace": f"/w/{MARK}"}])
    headers = _as_viewer(v1)
    listed = v1.client.get("/api/v1/findings", headers=headers)
    assert listed.status_code == 200 and listed.json()["items"]
    assert MARK not in listed.text
    one = v1.client.get("/api/v1/findings/ioc:domain:evil.example", headers=headers)
    assert one.status_code == 200 and MARK not in one.text
    assert one.json()["title"]   # what was caught still has a name


def test_agents_reach_the_view_without_their_folders_or_config_homes(v1, monkeypatch):
    instances = load_blackbox("agent_hooks.instances")
    model = load_blackbox("agent_hooks.instances.model")
    instances.store.put(model.Instance(key="claude-code:" + "a" * 16, agent="claude-code", kind="session", started=1.0,
                                       last=1.0, pid=os.getppid(), folder=f"/w/{MARK}", cwd=f"/Users/me/{MARK}",
                                       task=MARK, sandbox_profile=f"/{MARK}.sb#1"), flush=True)
    headers = _as_viewer(v1)
    for path in ("/api/v1/agents/instances", "/api/v1/agents", "/api/v1/agents/unprotected", "/api/v1/agents/connected"):
        answer = v1.client.get(path, headers=headers)
        assert answer.status_code == 200 and MARK not in answer.text, (path, answer.text[:300])


def test_shield_events_reach_the_view_without_commands_sessions_or_path_like_facts(v1, monkeypatch):
    contract = load_blackbox("shields.contract")
    session = contract.SessionSummary(id=f"s-{MARK}", agent="claude-code", model="m", start="", end="", status="",
                                      steps=1)
    event = contract.ShieldEvent(ts=1.0, identifier="files:protected-read", title="A protected file was read",
                                 severity="high", outcome="blocked", tool="Read", command=f"cat {MARK}", asked="",
                                 logo="", story="An agent was stopped.", session=session,
                                 facts=(contract.EventFact("Protected", f"~/{MARK}", mono=True),
                                        contract.EventFact("Agent", "claude-code")))
    monkeypatch.setattr(load_blackbox("shields"), "events", lambda shield_id: [event] if shield_id == "file-shield" else [])
    answer = v1.client.get("/api/v1/shields/file-shield/events", headers=_as_viewer(v1))
    assert answer.status_code == 200 and MARK not in answer.text
    item, = answer.json()["items"]
    assert {"label": "Agent", "value": "claude-code", "mono": False} in item["facts"]   # what is not a place stays


# -- the old routes ------------------------------------------------------------------------------------------------

@pytest.mark.browser_pairing   # the real paired-browser check: this client is no paired browser
def test_the_old_routes_take_the_viewer_key_on_a_read_and_refuse_it_on_a_change(v1):
    key = _viewer_key(v1)
    as_plain_program(v1)   # the view's proxy: a process whose parents were read and are no agent's
    v1.client.cookies.clear()
    assert v1.client.get("/api/shields", headers={"X-Blackbox-Token": key}).status_code == 200
    refused = v1.client.post("/api/settings", headers={"X-Blackbox-Token": key}, json={"mode": "audit"})
    assert refused.status_code in (401, 403), refused.text
    assert json.loads(v1.client.get("/api/session").text).get("token", "") in ("", v1.token)   # never the viewer key


def test_a_findings_id_names_the_persons_own_rule_to_the_view_only_as_an_opaque_id(v1):
    """A public graph's identifier names the threat for anyone; a local rule's can name the person's own (a watch rule's
    id holds the host they watch): the view reads those as an opaque id, and the threats an event's steps name too."""
    audit = load_blackbox("audit")
    audit.record(event="pre_tool_call", detail={"session_id": "s1", "tool_name": "web_fetch"},
                 findings=[{"identifier": f"watch:host:{MARK}.example", "category": "watch", "severity": "medium",
                            "title": "a watched host", "source": "custom"},
                           {"identifier": "ioc:domain:evil.example", "category": "ioc", "severity": "high",
                            "title": "a listed domain", "source": "public", "confirmed": True}])
    items = v1.client.get("/api/v1/findings", headers=_as_viewer(v1)).json()["items"]
    assert MARK not in json.dumps(items)
    ids = {item["id"] for item in items}
    assert "ioc:domain:evil.example" in ids and any(re.fullmatch(r"local:[0-9a-f]{16}", each) for each in ids)


def test_an_opaque_id_is_keyed_by_a_secret_of_this_blackbox_so_a_guest_can_not_guess_it(v1, tmp_path):
    """Security review AS2: a plain hash of a local rule's id lets a guest guess the watched host by hashing candidates.
    The opaque id is keyed by a random secret kept owner-only in Blackbox's home (refused to agents as every key file),
    stable across restarts."""
    import hashlib
    viewer = load_blackbox("engine.viewer")
    identifier = f"watch:host:{MARK}.example"
    first = viewer.opaque(identifier)
    assert first != "local:" + hashlib.sha256(identifier.encode("utf-8")).hexdigest()[:16]
    secret = v1.home / "viewer-opaque.key"
    assert secret.exists() and stat.S_IMODE(os.stat(secret).st_mode) == 0o600
    assert viewer.opaque(identifier) == first   # stable: the same secret is read again, never re-made
    verdict = load_blackbox("guard").tool_call_verdict(tool_name="read_file", args={"path": str(secret)}, cwd=str(v1.home))
    assert verdict["blocked"]


def test_the_s1_finding_names_either_key():
    scope = load_blackbox("dashboard.v1_routes.scope")
    scope._last_written.clear()   # no earlier test's row for this pid merges this one (one row per process a minute)
    recorded = []
    audit = load_blackbox("audit")
    original = audit.record_for
    try:
        audit.record_for = lambda framework, **kwargs: recorded.append(kwargs)   # S1's rows name their agent
        scope.record_high(agent="claude-code", pid=4242)
    finally:
        audit.record_for = original
    title = recorded[0]["findings"][0]["title"]
    assert "owner key or its read-only key" in title


# -- every other listed read: a planted marker reaches no viewer answer --------------------------------------------

def _viewer_get(v1, path):
    answer = v1.client.get(path, headers=_as_viewer(v1))
    assert answer.status_code == 200, (path, answer.text[:300])
    return answer


def test_a_file_shield_protected_place_reaches_no_shield_card_the_view_reads(v1, monkeypatch):
    """A protected place is set through File Shield's own route (as the owner does); its card rows and options name it."""
    monkeypatch.setattr(load_blackbox("shields.files.sandbox"), "sync", lambda *_a: {})
    as_plain_program(v1)
    added = v1.client.post("/api/v1/shields/file-shield/protected", headers={"X-Blackbox-Token": v1.bearer},
                           json={"path": f"~/Documents/{MARK}"})
    assert added.status_code == 200, added.text
    assert MARK in v1.client.get("/api/v1/shields/file-shield", headers={"X-Blackbox-Token": v1.bearer}).text   # planted
    for path in ("/api/v1/shields", "/api/v1/shields/file-shield"):
        assert MARK not in _viewer_get(v1, path).text, path


def test_agent_coverage_and_attach_coverage_reach_the_view_without_a_place(v1, monkeypatch):
    from types import SimpleNamespace
    hooks = load_blackbox("agent_hooks")
    monkeypatch.setattr(hooks, "rows", lambda: [SimpleNamespace(id="claude-code", name="Claude Code", state="hooked",
                                                                detail=f"hooks in /Users/me/{MARK}/settings.json",
                                                                last_event=1.0, events=3,
                                                                config=f"/Users/me/{MARK}/settings.json", sessions=(),
                                                                trust_note=f"trust the folder /Users/me/{MARK}")])
    monkeypatch.setattr(hooks.tracking, "live", lambda *_a, **_k: {"unprotected": []})
    row = {"kind": "claude-code", "target": f"/Users/me/{MARK}", "label": f"~/{MARK}", "seq": 1, "at": 1.0}
    monkeypatch.setattr(load_blackbox("attach"), "coverage",
                        lambda: {"auto_attach": True, "unprotected": [row], "recent": [row]})
    for path in ("/api/v1/agents/coverage", "/api/v1/agents/attach-coverage"):
        assert MARK not in _viewer_get(v1, path).text, path


def test_an_unprotected_runs_launch_and_reason_reach_the_view_not_even_without_a_slash(v1, monkeypatch):
    """A launch command with no "/" (``claude --resume <id>``) is still the person's command: emptied, never judged."""
    run = {"pid": 77, "agent": "claude-code", "name": "Claude Code", "launch": f"claude --resume {MARK}",
           "profile": f"/p/{MARK}", "folder": f"/w/{MARK}", "reason": f"started from /Users/me/{MARK}", "started": 1.0}
    monkeypatch.setattr(load_blackbox("agent_hooks").tracking, "live", lambda *_a, **_k: {"unprotected": [run]})
    answer = _viewer_get(v1, "/api/v1/agents/unprotected")
    assert MARK not in answer.text and answer.json()["items"][0]["pid"] == 77


def test_protection_freeze_lists_and_health_reach_the_view_without_the_persons_words_or_home(v1, monkeypatch):
    (v1.home / "protection-stopped.json").write_text(json.dumps({"since": 5.0, "by": MARK}), encoding="utf-8")
    shields = load_blackbox("shields")
    monkeypatch.setattr(shields, "freeze_status", lambda: {"frozen": True, "since": 9.0, "reason": f"{MARK} said so",
                                                           "level": "trusted", "organisation": f"{MARK} Ltd"})
    monkeypatch.setattr(shields.front, "network_read", lambda name: [
        {"id": "urlhaus", "name": "URLhaus", "names": 4, "problem": f"could not read /Users/me/{MARK}/lists.json"}])
    assert _viewer_get(v1, "/api/v1/protection").json() == {"stopped": True, "since": 5.0}
    for path in ("/api/v1/shields/network-shield/freeze", "/api/v1/shields/network-shield/lists"):
        assert MARK not in _viewer_get(v1, path).text, path
    v1.routes.publish(v1.app, BOUND_PORT)   # a running engine has taken its port: before that a proof is "starting"
    health = _viewer_get(v1, "/api/v1/health?nonce=" + "ab" * 16).json()
    assert str(v1.home) not in json.dumps(health) and v1.app.state.engine_instance not in json.dumps(health)
    assert health["proof"] in (None, "") and health["instance_id"] == ""


# -- the leaks the field review found (each red before its reduction) --------------------------------------------

def test_a_shield_events_identifier_and_its_named_facts_reach_the_view_only_as_opaque_or_empty(v1, monkeypatch):
    """Network Shield's identifier is ``ioc:domain:<the domain>`` (the very value the mono fact empties); an SSH event's
    Account is a login name and a sandbox denial's Program a path — none is shown fixed-width, each names the person."""
    contract = load_blackbox("shields.contract")
    none = contract.SessionSummary(id="", agent="", model="", start="", end="", status="", steps=0)
    event = contract.ShieldEvent(ts=1.0, identifier=f"ioc:domain:{MARK}.example", title="t", severity="high",
                                 outcome="blocked", tool="dns", command="", asked="", logo="", story="", session=none,
                                 facts=(contract.EventFact("Domain", f"{MARK}.example", mono=True),
                                        contract.EventFact("Account", MARK, identity=True),
                                        contract.EventFact("Program", f"{MARK}-tool", identity=True),
                                        contract.EventFact("Change", f"moved to /tmp/{MARK}", identity=True),
                                        contract.EventFact("List", "Verified threat graph")))
    monkeypatch.setattr(load_blackbox("shields"), "events", lambda shield_id: [event] if shield_id == "network-shield" else [])
    answer = _viewer_get(v1, "/api/v1/shields/network-shield/events")
    assert MARK not in answer.text
    item, = answer.json()["items"]
    assert re.fullmatch(r"local:[0-9a-f]{16}", item["identifier"])
    assert {"label": "List", "value": "Verified threat graph", "mono": False} in item["facts"]   # our own words stay
    # the event's id is an unkeyed hash of its time, command, session and fact values, and its time is shown: a guest
    # could test guesses against it, so the view reads it opaque too (it has no one-event read to need the real one)
    owner_id = load_blackbox("shields").event_id("network-shield", event)
    assert item["event_id"] != owner_id and re.fullmatch(r"local:[0-9a-f]{16}", item["event_id"])


def test_an_instances_id_parent_and_sub_agents_are_opaque_and_still_match_within_one_answer(v1):
    """The id is an unkeyed hash of the session id, or of the folder and the day: a guest could hash guessed folders."""
    instances = load_blackbox("agent_hooks.instances")
    model = load_blackbox("agent_hooks.instances.model")
    keys = load_blackbox("kernel.agent_hosts.session_keys")
    session = keys.session_key("claude-code", "", f"/Users/me/{MARK}")
    sub = "claude-code:" + "b" * 16
    instances.store.put(model.Instance(key=session, agent="claude-code", kind="session", started=1.0, last=1.0,
                                       pid=os.getppid()), flush=True)
    instances.store.put(model.Instance(key=sub, agent="claude-code", kind="sub-agent", started=2.0, last=2.0,
                                       parent=session, pid=os.getppid()), flush=True)
    answer = _viewer_get(v1, "/api/v1/agents/instances")
    assert session not in answer.text and session.split(":")[1] not in answer.text and sub not in answer.text
    items = answer.json()["items"]
    item, = [each for each in items if each["kind"] == "session" and each["sub_agents"]]
    assert re.fullmatch(r"local:[0-9a-f]{16}", item["id"]) and re.fullmatch(r"local:[0-9a-f]{16}", item["sub_agents"][0])
    subs = [each for each in items if each["kind"] == "sub-agent"]
    assert subs and all(each["parent"] == item["id"] and each["id"] == item["sub_agents"][0] for each in subs)


def test_a_findings_occurrence_and_host_agent_reach_the_view_empty(v1):
    """The occurrence opens the owner-only conversation read; the host agent is a name the person chose."""
    audit = load_blackbox("audit")
    audit.record(event="pre_tool_call", detail={"session_id": "s1", "tool_name": "terminal", "agent": MARK},
                 findings=[{"identifier": "ioc:domain:evil.example", "category": "ioc", "severity": "high",
                            "title": "a listed domain", "framework": "openclaw", "source": "public", "confirmed": True}])
    as_plain_program(v1)
    owner, = v1.client.get("/api/v1/findings", headers={"X-Blackbox-Token": v1.bearer}).json()["items"]
    assert owner["occurrence"] and owner["host_agent"] == MARK   # planted
    answer = _viewer_get(v1, "/api/v1/findings")
    assert MARK not in answer.text and owner["occurrence"] not in answer.text
    item, = answer.json()["items"]
    assert item["occurrence"] == "" and item["host_agent"] == ""
