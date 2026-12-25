"""``/api/v1`` on the real dashboard app: every route from the contract table, its scopes, the engine record and the
key written only after the port is bound (engine SDK design §3–§4, P4a; security review S1, G2, J15).

Contracts:
- every route of the v1 table is mounted; one the engine does not serve yet answers 501 ``internal``, never a
  made-up success; an unknown v1 path is a 404 envelope;
- the scope is decided per request: the bearer derived from the change token is OWNER — unless the calling
  process traces to an agent instance (S1: then AGENT, and a HIGH finding is recorded); no credential and an
  agent process is AGENT; anything else (no agent, or an ancestry that can not be read) is UNIDENTIFIED;
- an agent never changes state (403 ``agent_cannot_change``); an unidentified caller reads only health, check
  and the threat status (401); every error carries ``doc_url`` and ``request_id``;
- ``/api/v1/`` needs no raw change token at the browser boundary (its own scopes decide), but Host and Origin are
  still checked;
- health signs a nonce for the port the engine BOUND (J15), with the proof key derived from the change token;
- the change key file and ``engine.json`` are written after the port is bound, never by ``create_app`` (G2);
- the reads (I1 entries): the threat status for anyone, a lookup that could not tell answers 503
  ``graph_unavailable`` (never clean), a sync and a rescan are jobs asked again by id until done or failed, the
  agents, the shields, SSH access and the freeze as public records.
"""

from __future__ import annotations

import json
import os
import stat

import pytest
from _blackbox_loader import load_blackbox
from _v1_app import BOUND_PORT, build_v1, proof
from _v1_app import as_agent as _as_agent
from _v1_app import as_plain_program as _as_plain_program

from tests.waiting import wait_until


@pytest.fixture()
def v1(tmp_path, monkeypatch):
    return build_v1(tmp_path, monkeypatch)


def test_the_key_and_the_engine_record_are_written_only_after_the_port_is_bound(v1):
    key_file, record_file = v1.home / "dashboard-change.key", v1.home / "engine.json"
    assert not key_file.exists() and not record_file.exists()   # create_app alone writes neither (G2)
    v1.routes.publish(v1.app, BOUND_PORT)
    assert key_file.read_text(encoding="utf-8").strip() == v1.token
    assert stat.S_IMODE(os.stat(key_file).st_mode) == 0o600
    record = json.loads(record_file.read_text(encoding="utf-8"))
    assert record["port"] == BOUND_PORT and record["pid"] == os.getpid() and record["api"] == "v1"
    assert record["instance_id"] == v1.app.state.engine_instance and record["engine_version"]


def test_health_signs_the_bound_port_with_the_derived_proof_key(v1):
    v1.routes.publish(v1.app, BOUND_PORT)
    body = v1.client.get("/api/v1/health", params={"nonce": "n-1"}).json()
    assert body["state"] == "on" and body["home"] == str(v1.home)
    assert proof.verify(v1.token, "n-1", BOUND_PORT, body["instance_id"], body["proof"])
    assert v1.client.get("/api/v1/health").json()["proof"] is None


def test_an_owner_with_the_bearer_gets_owner_scope(v1):
    _as_plain_program(v1)
    assert v1.client.get("/api/v1/findings", headers={"X-Blackbox-Token": v1.bearer}).status_code == 200


def test_the_raw_token_is_not_a_v1_credential(v1):
    _as_plain_program(v1)
    answer = v1.client.get("/api/v1/findings", headers={"X-Blackbox-Token": v1.token})
    assert answer.status_code == 401 and answer.json()["error"]["code"] == "not_authorized"


def test_an_owner_key_used_from_an_agent_process_is_downgraded_and_recorded(v1, monkeypatch):
    """S1: a hooks-only agent that read the key file gets agent scope, and a HIGH finding says so."""
    recorded = []
    monkeypatch.setattr(v1.routes.scope, "record_high", lambda **facts: recorded.append(facts))
    _as_agent(v1)
    answer = v1.client.post("/api/v1/settings", json={"mode": "audit"}, headers={"X-Blackbox-Token": v1.bearer})
    assert answer.status_code == 403 and answer.json()["error"]["code"] == "agent_cannot_change"
    assert recorded and recorded[0]["agent"] == "claude-code"


def test_an_agent_never_changes_and_never_reads_owner_data(v1):
    _as_agent(v1)
    change = v1.client.post("/api/v1/settings", json={"mode": "audit"})
    assert change.status_code == 403 and change.json()["error"]["code"] == "agent_cannot_change"
    read = v1.client.get("/api/v1/settings")
    assert read.status_code == 403 and read.json()["error"]["code"] == "scope_refused"


def test_an_unidentified_caller_reads_nothing_but_health_check_and_threat_status(v1):
    _as_plain_program(v1)
    findings = v1.client.get("/api/v1/findings")
    assert findings.status_code == 401
    error = findings.json()["error"]
    assert error["code"] == "not_authorized" and error["doc_url"].endswith("/docs/errors/not_authorized")
    assert error["request_id"]
    assert v1.client.get("/api/v1/health").status_code == 200


def test_an_ancestry_that_can_not_be_read_is_never_an_agent(v1):
    v1.caller["asker"] = v1.asker(pid=4244, program="/x", signer="", agent="claude-code", read=False)
    assert v1.client.get("/api/v1/findings").status_code == 401   # unidentified, not the agent it claims


def test_check_judges_for_the_asking_agent(v1, monkeypatch):
    guard = load_blackbox("guard")
    asked = {}

    def fake(tool_name="", args=None, cwd="", agent="", **_):
        asked.update(tool=tool_name, agent=agent)
        return {"findings": [], "blocked": [], "decision": "", "message": "", "notes": []}

    monkeypatch.setattr(guard, "tool_call_verdict", fake)
    _as_agent(v1, "codex")
    verdict = v1.client.post("/api/v1/check", json={"tool": "bash", "args": {"command": "ls"}}).json()
    assert verdict["decision"] == "allow" and verdict["checked"] is True and asked == {"tool": "bash", "agent": "codex"}


#: The codes a caller the route's scopes do not admit is refused with (any other error is the route's own answer).
SCOPE_REFUSALS = ("not_authorized", "scope_refused", "agent_cannot_change", "caller_unverified")


def test_every_contract_route_is_mounted_and_unserved_ones_answer_501(v1, monkeypatch):
    """Each route is called as a caller its scopes admit; one the engine does not serve yet answers 501. The long
    calls are faked: this test must never start a real sync or attach (LES-120)."""
    engine = load_blackbox("engine")
    contract = engine.contract
    job = engine.models.Job(id="job_fake", kind="fake")
    monkeypatch.setattr(v1.app.state.engine, "start_sync", lambda: job)
    monkeypatch.setattr(v1.app.state.engine, "start_rescan", lambda: job)
    for route in contract.ROUTES:
        if contract.OWNER in route.scopes:
            _as_plain_program(v1)
            headers = {"X-Blackbox-Token": v1.bearer}
        else:
            _as_agent(v1)
            headers = {}
        answer = v1.client.request(route.method, route.path.replace("{id}", "x"), headers=headers,
                                   json={} if route.method == "POST" else None)
        error = answer.json().get("error") if answer.status_code >= 400 else None
        code = error.get("code") if isinstance(error, dict) else None   # hooks.event keeps its handler's own shape
        assert code not in SCOPE_REFUSALS, (route.operation, answer.status_code, code)   # admitted (a 403 may be its own answer)
        if route.operation not in v1.routes.SERVED:
            assert answer.status_code == 501 and answer.json()["error"]["code"] == "internal", route.operation
    _as_plain_program(v1)
    missing = v1.client.get("/api/v1/nothing-here", headers={"X-Blackbox-Token": v1.bearer})
    assert missing.status_code == 404 and missing.json()["error"]["code"] == "not_found"


def test_v1_passes_the_browser_boundary_without_the_raw_token_but_not_a_foreign_origin(v1):
    _as_agent(v1)
    assert v1.client.post("/api/v1/check", json={"tool": "bash"}).status_code != 403
    foreign = v1.client.post("/api/v1/check", json={"tool": "bash"}, headers={"Origin": "https://evil.example"})
    assert foreign.status_code == 403


def test_the_owner_key_from_a_process_whose_ancestry_can_not_be_read_is_no_credential(v1):
    """The security review's HIGH on S1 (it replaced P1's "such an owner reads"): the owner credential from a process
    whose parents can not be read, or from no process found at all, is UNIDENTIFIED on every route — reads included
    (the placement contracts and their HIGH finding: test_blackbox_dashboard_v1_owner_key_placement)."""
    v1.caller["asker"] = v1.asker(pid=4245, program="/x", signer="", agent="", read=False)
    headers = {"X-Blackbox-Token": v1.bearer}
    assert v1.client.get("/api/v1/findings", headers=headers).status_code == 401
    change = v1.client.post("/api/v1/agents/rescan", json={}, headers=headers)
    assert change.status_code == 401 and change.json()["error"]["code"] == "not_authorized"
    v1.caller["asker"] = v1.asker(pid=0, program="", signer="", agent="", read=True)   # no process found at all
    assert v1.client.post("/api/v1/agents/rescan", json={}, headers=headers).json()["error"]["code"] == "not_authorized"


def _unresolved_v1_routes(app) -> list[str]:
    """Every /api/v1 route of *app* that is neither a contract route (same path and method) nor the catch-all:
    such a route would skip the boundary's token check without resolving its caller (security review P2)."""
    contract, mounted = load_blackbox("engine").contract, load_blackbox("dashboard.v1_routes")._mounted_path
    allowed = {(mounted(route.path), route.method) for route in contract.ROUTES}   # as the app mounts them (an id with a /)
    found = []
    for route in app.routes:
        path = getattr(route, "path", "")
        if not path.startswith("/api/v1") or path == "/api/v1/{rest:path}":
            continue
        for method in sorted(set(getattr(route, "methods", None) or ()) - {"HEAD", "OPTIONS"}):
            if (path, method) not in allowed:
                found.append(f"{method} {path}")
    return found


def test_every_v1_route_is_a_contract_route_or_the_catch_all(v1):
    assert _unresolved_v1_routes(v1.app) == []


def test_the_v1_route_guard_catches_a_route_outside_the_contract(v1):
    @v1.app.post("/api/v1/side-door")
    def side_door() -> dict:
        return {}

    assert _unresolved_v1_routes(v1.app) == ["POST /api/v1/side-door"]


def test_every_error_code_has_a_help_page_that_resolves(v1):
    """Every error's ``doc_url`` (``/docs/errors/<code>``) answers a page: the written page from
    ``docs/sdk/errors/<code>.md`` when there is one, else the engine's own one-line description — never a 404 for
    a code the engine or a client raises (the benchmark's gap: a client's own codes had no page); an unknown code is
    a 404."""
    codes = load_blackbox("engine").errors.HELP_CODES
    for code in codes:
        page = v1.client.get(f"/docs/errors/{code}")
        assert page.status_code == 200 and code in page.text and "text/html" in page.headers["content-type"], code
    assert v1.client.get("/docs/errors/made-up-code").status_code == 404
    assert v1.client.get("/docs/errors/..%2F..%2Fsecrets").status_code == 404


def test_a_written_help_page_is_served_escaped(v1, tmp_path, monkeypatch):
    pages = tmp_path / "errors"
    pages.mkdir()
    (pages / "not_found.md").write_text("# Not found\n\n<script>alert(1)</script> the thing is gone", encoding="utf-8")
    monkeypatch.setattr(v1.routes.help_pages, "PAGES", pages)
    page = v1.client.get("/docs/errors/not_found").text
    assert "the thing is gone" in page and "<script>" not in page and "&lt;script&gt;" in page


def _instance_is(monkeypatch, key):
    """The connection resolves to the agent instance *key* (U1); the two U1 tests resolve it from real ancestry."""
    monkeypatch.setattr(load_blackbox("agent_hooks"), "instance_of", lambda agent, pid: key)


def test_events_resume_and_an_agent_sees_only_its_own(v1, monkeypatch):
    log = load_blackbox("kernel.event_log")
    log.emit("finding", "f-codex", "x", agent="codex", instance="codex:mine")
    log.emit("finding", "f-claude", "y", agent="claude-code", instance="claude-code:theirs")
    log.emit("finding", "f-codex-2", "z", agent="codex", instance="codex:another")
    _instance_is(monkeypatch, "codex:mine")
    _as_plain_program(v1)
    owner = v1.client.get("/api/v1/events", headers={"X-Blackbox-Token": v1.bearer}).json()
    assert [event["ref"] for event in owner["items"]] == ["f-codex", "f-claude", "f-codex-2"] and owner["next_cursor"]
    _as_agent(v1, "codex")
    own = v1.client.get("/api/v1/events").json()
    assert [event["ref"] for event in own["items"]] == ["f-codex"]


# -- the reads and the long calls (I1 entries) -----------------------------------------------------------------
def _owner_get(v1, path):
    _as_plain_program(v1)
    return v1.client.get(path, headers={"X-Blackbox-Token": v1.bearer})


def test_anyone_reads_the_threat_status(v1, monkeypatch):
    sync = load_blackbox("sync")
    monkeypatch.setattr(sync, "threat_status", lambda cfg, rs: sync.GraphStatus("behind", 9, 0))
    _as_plain_program(v1)
    answer = v1.client.get("/api/v1/threats").json()
    assert {key: answer[key] for key in ("state", "verified_rules", "community_rules", "last_sync")} == {
        "state": "behind", "verified_rules": 9, "community_rules": 0, "last_sync": None}
    # the Graph page's meter is the owner's (test_blackbox_dashboard_v1_graph_page.py): null for anyone else
    assert all(value is None for key, value in answer.items() if key not in ("state", "verified_rules", "community_rules"))


def test_a_lookup_names_the_match_and_never_answers_clean_when_it_could_not_tell(v1, monkeypatch):
    ruleset = load_blackbox("ruleset")
    answer = {"found": ruleset.ValueLookup("evil.example", True, "hit", "x", {"title": "Bad", "severity": "high",
                                                                               "category": "domain"})}
    monkeypatch.setattr(ruleset, "lookup_value", lambda value: answer["found"])
    _as_agent(v1)
    hit = v1.client.get("/api/v1/threats/lookup", params={"value": "evil.example"}).json()
    assert hit == {"value": "evil.example", "found": True, "tier": "verified", "category": "domain",
                   "severity": "high", "title": "Bad", "checked": [], "matches": [], "hint": ""}
    answer["found"] = ruleset.ValueLookup("evil.example", outcome="could-not-tell", reason="graph down")
    unsure = v1.client.get("/api/v1/threats/lookup", params={"value": "evil.example"})
    assert unsure.status_code == 503 and unsure.json()["error"]["code"] == "graph_unavailable"
    assert v1.client.get("/api/v1/threats/lookup").status_code == 400


def test_a_sync_is_a_job_asked_again_until_done_or_failed(v1, monkeypatch):
    sync = load_blackbox("sync")
    result = {"ok": True}
    monkeypatch.setattr(sync, "run_once", lambda load_config, rs: dict(result))
    _as_plain_program(v1)
    headers = {"X-Blackbox-Token": v1.bearer}
    for ok, state, code in ((True, "done", None), (False, "failed", "graph_unavailable")):
        result["ok"] = ok
        job = v1.client.post("/api/v1/threats/sync", headers=headers).json()
        assert job["kind"] == "threats.sync" and job["id"].startswith("job_")
        wait_until(lambda: v1.client.get(f"/api/v1/jobs/{job['id']}", headers=headers).json()["state"] != "running",
                   what="the sync job")
        final = v1.client.get(f"/api/v1/jobs/{job['id']}", headers=headers).json()
        assert (final["state"], final["error_code"]) == (state, code) and final["finished_at"]
    assert v1.client.get("/api/v1/jobs/job_unknown", headers=headers).status_code == 404


def test_the_agents_are_listed_with_stable_ids_and_a_rescan_is_a_job(v1, monkeypatch):
    attach = load_blackbox("attach")
    monkeypatch.setattr(attach, "agents", lambda: [
        {"kind": "hermes", "target": "/home/a/.hermes", "protected": True, "available": True},
        {"kind": "openclaw", "target": "", "protected": False, "available": False, "disabled_reason": "not found"}])
    rounds = []

    class Rescan:
        def __init__(self, stopped):
            assert stopped() is False

        def once(self, *, force=False):
            rounds.append(force)
            return []

    monkeypatch.setattr(attach, "AgentRescan", Rescan)
    listed = _owner_get(v1, "/api/v1/agents").json()["items"]
    assert [(row["name"], row["installed"], row["protected"]) for row in listed] == [
        ("Hermes", True, True), ("OpenClaw", False, False)]
    assert listed[0]["id"].startswith("hermes-") and listed[1]["id"] == "openclaw"
    # the agents screen's batch (§17): each row's kind and folder, and why one is not available (DEC-298)
    assert [(row["kind"], row["folder"], row["reason"]) for row in listed] == [
        ("hermes", "/home/a/.hermes", ""), ("openclaw", "", "not found")]
    assert listed == _owner_get(v1, "/api/v1/agents").json()["items"]   # stable from one read to the next
    job = v1.client.post("/api/v1/agents/rescan", headers={"X-Blackbox-Token": v1.bearer}).json()
    wait_until(lambda: _owner_get(v1, f"/api/v1/jobs/{job['id']}").json()["state"] == "done", what="the rescan job")
    assert rounds == [True]
    _as_agent(v1)
    assert v1.client.get("/api/v1/agents").status_code == 403


def test_the_shields_ssh_access_and_the_freeze_are_public_records(v1, monkeypatch):
    listed = _owner_get(v1, "/api/v1/shields").json()["items"]
    ids = {row["id"] for row in listed}
    card = {"id", "name", "enabled", "blocking", "tagline", "beta", "claims", "options", "problems", "sections",
            "page"}   # its own page on the dashboard (the shield cards' move onto v1)
    assert {"file-shield", "network-shield"} <= ids and all(set(row) == card for row in listed)
    assert _owner_get(v1, "/api/v1/shields/file-shield").json()["id"] == "file-shield"
    assert _owner_get(v1, "/api/v1/shields/no-such-shield").status_code == 404
    shields = load_blackbox("shields")
    monkeypatch.setattr(shields, "ssh_status", lambda: {
        "control": {"fresh": True}, "sessions": [{"direction": "in"}, {"direction": "out"}],
        "inventory": {"keys": [{"approved": True}, {"approved": False}]}})
    monkeypatch.setattr(shields, "freeze_status", lambda: {"frozen": True, "since": 12.0, "reason": "a HIGH finding"})
    # The three counts keep their meaning; the record has grown (additively) to the Network Shield page's whole view
    # (A4, test_blackbox_dashboard_v1_network.py).
    ssh = _owner_get(v1, "/api/v1/shields/network-shield/ssh").json()
    assert {name: ssh[name] for name in ("enabled", "sessions", "keys_waiting")} == {"enabled": True, "sessions": 1,
                                                                                    "keys_waiting": 1}
    freeze = _owner_get(v1, "/api/v1/shields/network-shield/freeze").json()
    assert {name: freeze[name] for name in ("frozen", "since", "reason")} == {"frozen": True, "since": 12.0,
                                                                               "reason": "a HIGH finding"}


def test_r1_an_agents_lookups_are_rate_limited_per_agent(v1, monkeypatch):
    """Security review S6 (R1): an agent can not sweep the threat graph value by value; the limit is per agent, keyed on the
    agent the engine resolved from the process, and the owner is not limited."""
    ruleset, limits = load_blackbox("ruleset"), load_blackbox("dashboard.v1_routes.limits")
    monkeypatch.setattr(ruleset, "lookup_value", lambda value: ruleset.ValueLookup(value))
    monkeypatch.setattr(limits, "AGENT_LOOKUPS_PER_MINUTE", 3)
    limits.LOOKUPS.clear()
    _as_agent(v1, "codex")
    statuses = [v1.client.get("/api/v1/threats/lookup", params={"value": f"x{n}.example"}).status_code for n in range(4)]
    assert statuses == [200, 200, 200, 429]
    limited = v1.client.get("/api/v1/threats/lookup", params={"value": "y.example"})
    assert limited.json()["error"]["code"] == "rate_limited" and int(limited.headers["retry-after"]) >= 1
    _as_agent(v1, "claude-code")
    assert v1.client.get("/api/v1/threats/lookup", params={"value": "z.example"}).status_code == 200
    assert all(_owner_get(v1, f"/api/v1/threats/lookup?value=o{n}.example").status_code == 200 for n in range(5))


def test_r2_a_sync_asked_while_one_runs_answers_the_running_job(v1, monkeypatch):
    import threading
    sync = load_blackbox("sync")
    release = threading.Event()
    monkeypatch.setattr(sync, "run_once", lambda load_config, rs: release.wait(10) and {"ok": True})
    headers = {"X-Blackbox-Token": v1.bearer}
    _as_plain_program(v1)
    first = v1.client.post("/api/v1/threats/sync", headers=headers).json()
    second = v1.client.post("/api/v1/threats/sync", headers=headers).json()
    assert second["id"] == first["id"] and second["state"] == "running"
    release.set()
    wait_until(lambda: v1.client.get(f"/api/v1/jobs/{first['id']}", headers=headers).json()["state"] == "done",
               what="the sync job")
    assert v1.client.post("/api/v1/threats/sync", headers=headers).json()["id"] != first["id"]   # a new one after


def test_the_owners_findings_page_carries_its_total_an_agents_does_not(v1, monkeypatch):
    audit = load_blackbox("audit")
    rows = [{"identifier": f"f-{n}", "category": "dependency", "severity": "high", "title": "t", "framework": "codex"}
            for n in range(3)]
    monkeypatch.setattr(audit, "read_findings", lambda limit=100, offset=0: rows[offset:offset + limit])
    monkeypatch.setattr(audit, "count_findings", lambda: 3)
    assert _owner_get(v1, "/api/v1/findings?limit=2").json()["total"] == 3
    _as_agent(v1, "codex")
    assert "total" not in v1.client.get("/api/v1/findings?limit=2").json()


def _prompt_row(**more):
    return {"identifier": "inj-1", "category": "injection", "severity": "high", "title": "prompt injection",
            "framework": "codex", "evidence": "the person's own words here", "matched": "ignore previous",
            "found_in": "in-user-prompt", "fields": {"context": "in-user-prompt", "pattern": "p-1"},
            "rule_subject": "urn:rule:7", "session_id": "codex:mine", **more}


def test_an_agent_never_gets_the_persons_words_from_a_prompt_finding(v1, monkeypatch):
    """The privacy review, item 5: for a finding met in the person's own prompt, evidence and matched hold their
    conversation — withheld from every caller but the owner; the owner still sees them."""
    audit = load_blackbox("audit")
    monkeypatch.setattr(audit, "read_findings", lambda limit=100, offset=0: [_prompt_row()][offset:offset + limit])
    _as_agent(v1, "codex")
    _instance_is(monkeypatch, "codex:mine")
    for found in (v1.client.get("/api/v1/findings").json()["items"][0], v1.client.get("/api/v1/findings/inj-1").json()):
        assert (found["evidence"], found["matched"], found["rule"]) == ("", "", "")
        assert found["fields"] == {"context": "in-user-prompt"} and found["found_in"] == "in-user-prompt"
    owner = _owner_get(v1, "/api/v1/findings").json()["items"][0]
    assert owner["evidence"] == "the person's own words here" and owner["matched"] == "ignore previous"


def test_a_check_verdict_gives_an_agent_neither_the_persons_words_nor_rule_ids(v1, monkeypatch):
    """The check path too: a live verdict's finding names its prompt context only in fields (no found_in key yet),
    and an agent's view of a verdict names no rule (S6, as its findings list)."""
    guard = load_blackbox("guard")
    row = _prompt_row()
    row.pop("found_in")
    monkeypatch.setattr(guard, "tool_call_verdict", lambda **_: {"findings": [row, {
        "identifier": "f-2", "category": "dependency", "severity": "high", "title": "bad", "evidence": "npm i x",
        "matched": "x", "rule_subject": "urn:rule:8"}], "blocked": [], "decision": "flag", "message": "", "notes": []})
    _as_agent(v1, "codex")
    first, second = v1.client.post("/api/v1/check", json={"tool": "bash", "args": {}}).json()["findings"]
    assert (first["evidence"], first["matched"], first["rule"]) == ("", "", "")
    assert (second["evidence"], second["matched"], second["rule"]) == ("npm i x", "x", "")   # not a prompt finding
    _as_plain_program(v1)
    owner = v1.client.post("/api/v1/check", headers={"X-Blackbox-Token": v1.bearer}, json={"tool": "bash"}).json()
    assert owner["findings"][0]["evidence"] == "the person's own words here" and owner["findings"][1]["rule"] == "urn:rule:8"


def _two_instances(v1, monkeypatch):
    """Two claude-code instances in two projects. The asking process is THIS test process; instance A's agent process
    is its parent (an ancestor), instance B's a process that is no ancestor of it."""
    import os
    import time
    instances = load_blackbox("agent_hooks.instances")
    model = load_blackbox("agent_hooks.instances.model")
    now = time.time()
    for key, pid, folder in (("claude-code:aaaaaaaaaaaaaaaa", os.getppid(), "project-a"),
                             ("claude-code:bbbbbbbbbbbbbbbb", 999_999_999, "project-b")):
        instances.store.put(model.Instance(key=key, agent="claude-code", kind="session", started=now, last=now,
                                           pid=pid, folder=folder), flush=True)
    v1.caller["asker"] = v1.asker(pid=os.getpid(), program="/usr/bin/claude", signer="", agent="claude-code", read=True)
    audit = load_blackbox("audit")
    rows = [{"identifier": ident, "category": "dependency", "severity": "high", "title": title, "framework": "claude-code",
             "session_id": session, "workspace": workspace, "evidence": "e"}
            for ident, title, session, workspace in (("f-a", "in project a", "claude-code:aaaaaaaaaaaaaaaa", "/a"),
                                                     ("f-b", "in project b", "claude-code:bbbbbbbbbbbbbbbb", "/b"))]
    monkeypatch.setattr(audit, "read_findings", lambda limit=100, offset=0: rows[offset:offset + limit])
    return rows


def test_u1_an_agent_sees_only_its_own_instances_findings(v1, monkeypatch):
    """Security review U1: an agent's view is keyed on the instance its connection resolves to, never its agent TYPE: another
    claude-code instance in another project is not readable — list, one finding or events."""
    _two_instances(v1, monkeypatch)
    assert [row["id"] for row in v1.client.get("/api/v1/findings").json()["items"]] == ["f-a"]
    assert v1.client.get("/api/v1/findings/f-b").status_code == 404
    assert v1.client.get("/api/v1/findings/f-a").status_code == 200
    log = load_blackbox("kernel.event_log")
    log.emit("finding", "f-a", "in project a", agent="claude-code", instance="claude-code:aaaaaaaaaaaaaaaa")
    log.emit("finding", "f-b", "in project b", agent="claude-code", instance="claude-code:bbbbbbbbbbbbbbbb")
    assert [event["ref"] for event in v1.client.get("/api/v1/events").json()["items"]] == ["f-a"]


def test_u1_an_agent_whose_instance_can_not_be_told_sees_nothing(v1, monkeypatch):
    """Could not tell which instance is asking: nothing, never every instance of its type (LES-159)."""
    import os
    _two_instances(v1, monkeypatch)
    v1.caller["asker"] = v1.asker(pid=os.getpid(), program="/usr/bin/x", signer="", agent="codex", read=True)
    assert v1.client.get("/api/v1/findings").json()["items"] == []
    _as_plain_program(v1)
    owner = v1.client.get("/api/v1/findings", headers={"X-Blackbox-Token": v1.bearer}).json()["items"]
    assert [row["id"] for row in owner] == ["f-a", "f-b"]   # the owner sees every instance


def test_u1_a_hermes_caller_sees_its_own_findings_and_events_through_its_tracked_instance(v1, monkeypatch):
    """The security review's check of U1 (the instance key equals the rows' session_id): the Hermes guard writes the agent's RAW
    session id, while the tracker keys a Hermes session ``session_key("hermes", raw, "")``. A Hermes caller then saw
    none of its own findings and events (it failed closed, but "an agent reads its own" did not hold). Written through
    the real audit writer; another Hermes session's finding stays unreadable."""
    audit, hosts = load_blackbox("audit"), load_blackbox("kernel.agent_hosts")
    mine, theirs = "20261222_010101_aaaa", "20261222_020202_bbbb"
    for raw, ident in ((mine, "f-mine"), (theirs, "f-theirs")):
        audit.record(event="pre_tool_call", detail={"session_id": raw, "tool_name": "terminal"},
                     findings=[{"identifier": ident, "category": "dependency", "severity": "high", "title": ident,
                                "evidence": "e"}])
    _instance_is(monkeypatch, hosts.session_key("hermes", mine, ""))
    _as_agent(v1, "hermes")
    assert [row["id"] for row in v1.client.get("/api/v1/findings").json()["items"]] == ["f-mine"]
    assert v1.client.get("/api/v1/findings/f-theirs").status_code == 404
    events = v1.client.get("/api/v1/events").json()["items"]
    assert [event["ref"] for event in events if event["kind"] == "finding"] == ["f-mine"]


def test_u1_two_open_sessions_on_one_pid_resolve_to_the_newest(v1):
    """The engine owner's review: /clear or a resume can leave two open sessions on one agent process; the connection belongs to
    the one started last, whatever order the store keeps them in."""
    import os
    import time
    instances = load_blackbox("agent_hooks.instances")
    model = load_blackbox("agent_hooks.instances.model")
    now = time.time()
    for key, started in (("claude-code:newnewnewnewnewne", now), ("claude-code:oldoldoldoldoldo", now - 60)):
        instances.store.put(model.Instance(key=key, agent="claude-code", kind="session", started=started, last=now,
                                           pid=os.getppid()), flush=True)
    assert instances.instance_of("claude-code", os.getpid()) == "claude-code:newnewnewnewnewne"


def test_a_shields_card_is_sanitised_as_the_dashboards_and_never_shows_a_personal_option(v1, monkeypatch):
    """The shields screen's batch (§18): the card's words through the dashboard's one sanitiser (controls stripped,
    indicators defanged), a logo only as a path on this engine, a personal option (the person's own wallet
    addresses) never, and the identifier patterns the shield claims (its mark on a finding)."""
    shields = load_blackbox("shields")
    contract = load_blackbox("shields.contract")
    mode = contract.ShieldMode(enabled=True, options={"wallets": ("metamask",), "own_addresses": ("0xabc",)},
                               personal=frozenset({"own_addresses"}), problems=("bad\u202eoption",))
    row = contract.StatusRow(icon="ok", state="ok", text="see https://evil.example/x", sub="", logo="https://x/y.svg")
    status = contract.ShieldStatus(shield_id="trader", mode=mode, blocking=True,
                                   sections=(contract.StatusSection(title="Found", help="h", rows=(row,)),))
    monkeypatch.setattr(shields, "statuses", lambda: [status])
    kind = type("Kind", (), {"identifier": "trader-*"})()
    monkeypatch.setattr(shields, "get", lambda shield_id: type("S", (), {"name": "Trader Shield", "tagline": "wallets", "beta": True,
                                                                          "finding_kinds": (kind,)})())
    (card,) = _owner_get(v1, "/api/v1/shields").json()["items"]
    assert card["options"] == [{"name": "wallets", "values": ["metamask"]}] and "0xabc" not in str(card)
    assert card["claims"] == ["trader-*"] and (card["tagline"], card["beta"], card["blocking"]) == ("wallets", True, True)
    shown = card["sections"][0]["rows"][0]
    assert "https://evil.example" not in shown["text"] and shown["logo"] == ""
    assert "\u202e" not in card["problems"][0]
