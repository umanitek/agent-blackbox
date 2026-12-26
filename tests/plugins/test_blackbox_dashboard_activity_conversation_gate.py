"""The dashboard's old activity reads send the person's conversation only as the conversation-text switch allows
(BB-134; DEC-290's one gate, ``engine.conversation``).

``/api/local-activity`` (the Local graph tab), ``/api/findings`` and ``/api/audit`` rebuild their rows from this
machine's logs, and each finding row carries its ``context``: the turn that asked, the tool's input and its result.
They sent it whatever the switch said, and the Local graph tab also sent each threat's ``evidence`` (it can quote the
prompt) and each tool call's ``action`` (its command). Contracts:

* switch ``off``: none of the three sends a conversation — a finding's context, nor any tool call's input (``args``)
  or output (``result``: DEC-290 counts both as conversation, review CI1); the Local graph sends no evidence and no
  command either; the rows are otherwise whole (every threat, session and identifier is still there);
* ``this-dashboard`` or ``on``: Blackbox's own page (a paired browser) gets them, and each such read writes the
  conversation-read audit row (the route and how many it served); any other holder of the session token gets none,
  even with ``on`` (review CI2: it reads conversation through v1, checked and audited);
* the Playground's copy of the Local graph (sandbox mode) is gated the same way.

v1's Local graph read (``findings.local_graph``) never sends them; its threats' ``occurrence`` is what the gated
conversation read takes.
"""

from __future__ import annotations

import json
import os
import time
from pathlib import Path

import pytest
from _blackbox_loader import load_blackbox

from plugins.blackbox import audit

TURN, INPUT, EVIDENCE, COMMAND = "MARK-turn-5c1", "MARK-input-5c1", "MARK-evidence-5c1", "MARK-command-5c1"
OUTPUT = "MARK-output-5c1"
CONVERSATION = (TURN, INPUT, COMMAND, OUTPUT)   # the command is the tool's input (args) on every route
QUOTED = (EVIDENCE, COMMAND)


def _record() -> None:
    audit.record(event="pre_tool_call",
                 detail={"session_id": "s-gate", "tool_name": "terminal", "tool_call_id": "c-gate",
                         "args": {"command": f"curl {COMMAND}"},
                         "context": {"turns": [{"role": "user", "text": TURN}], "input": INPUT}},
                 findings=[{"identifier": "ioc:domain:evil.example", "category": "ioc", "severity": "high",
                            "title": "a listed domain", "evidence": EVIDENCE}])
    # A row an older Blackbox wrote: it kept the tool's output, which this one never stores (BB-318).
    row = {"ts": time.time(), "event": "post_tool_call", "detail": {"session_id": "s-gate", "tool_name": "terminal",
                                                                    "tool_call_id": "c-gate", "result": f"200 OK {OUTPUT}"}}
    with open(Path(os.environ["BLACKBOX_HOME"]) / "audit.jsonl", "a", encoding="utf-8") as log:
        log.write(json.dumps(row) + "\n")


@pytest.fixture
def page(tmp_path, monkeypatch):
    pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bbhome"))
    _record()
    client = TestClient(load_blackbox("dashboard.server").create_app(), base_url="http://127.0.0.1:9700")   # never `with`: no start-up loops
    token = client.get("/api/session").json()["token"]
    return lambda path: client.get(path, headers={"x-blackbox-token": token}).text


def _switch(monkeypatch, serve: str) -> None:
    monkeypatch.setattr(load_blackbox("engine.conversation.setting"), "serving", lambda now=None: serve)


def _not_the_page(monkeypatch) -> None:
    monkeypatch.setattr(load_blackbox("dashboard.session_gate"), "paired_browser", lambda request: False)


@pytest.mark.parametrize("path", ["/api/local-activity", "/api/findings", "/api/audit"])
def test_with_the_switch_off_no_activity_read_sends_the_conversation(page, monkeypatch, path):
    _switch(monkeypatch, "off")
    answer = page(path)
    assert not [marker for marker in CONVERSATION if marker in answer], path
    assert "ioc:domain:evil.example" in answer or path == "/api/audit"   # the rows are still there


def test_with_the_switch_off_the_local_graph_sends_no_evidence_or_command_and_keeps_its_threats(page, monkeypatch):
    _switch(monkeypatch, "off")
    answer = json.loads(page("/api/local-activity"))
    assert not [marker for marker in QUOTED if marker in json.dumps(answer)]
    threats = [threat for session in answer["sessions"] for event in session["events"] for threat in event.get("threats", ())]
    assert [threat["identifier"] for threat in threats] == ["ioc:domain:evil.example"]


def test_this_dashboard_shows_blackboxs_own_page_the_conversation_and_no_other_program(page, monkeypatch):
    _switch(monkeypatch, "this-dashboard")
    # the Local graph's tree holds no tool output (only whether it worked); an older audit row holds it
    assert all(marker in page("/api/local-activity") for marker in (TURN, INPUT, COMMAND, EVIDENCE))
    assert OUTPUT in page("/api/audit")
    _not_the_page(monkeypatch)
    answer = page("/api/local-activity")
    assert not [marker for marker in (*CONVERSATION, *QUOTED) if marker in answer]


@pytest.mark.parametrize("path", ["/api/local-activity", "/api/findings", "/api/audit"])
def test_with_the_switch_on_a_token_holder_that_is_not_the_page_gets_no_conversation(page, monkeypatch, path):
    _switch(monkeypatch, "on")
    _not_the_page(monkeypatch)
    answer = page(path)
    # the Local graph's tree drops evidence too; the findings and audit rows keep a finding's evidence, as v1 does
    hidden = (*CONVERSATION, *QUOTED) if path == "/api/local-activity" else CONVERSATION
    assert not [marker for marker in hidden if marker in answer], path


def test_the_pages_read_of_the_conversation_is_audited_with_its_route_and_count(page, monkeypatch):
    _switch(monkeypatch, "on")
    assert TURN in page("/api/findings")
    rows = [row for row in audit.read_audit(limit=50) if row.get("event") == "sdk.conversation_read"]
    assert [(row["detail"]["kind"], row["detail"]["route"]) for row in rows] == [("old-route", "/api/findings")]
    assert int(row["detail"]["count"]) >= 1 if (row := rows[0]) else False


def test_the_playgrounds_local_graph_is_gated_the_same_way(tmp_path, monkeypatch):
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bbhome"))
    _record()
    routes, playground = load_blackbox("dashboard.playground_routes"), load_blackbox("playground")
    monkeypatch.setattr(playground, "sandbox_activity", lambda max_sessions=60: audit.read_local_activity())
    monkeypatch.setattr(playground, "recent_tests", lambda limit=100: audit.read_findings())
    monkeypatch.setattr(playground, "sandbox_audit", lambda limit=200: audit.read_audit())
    settings = lambda: type("S", (), {"community_sandbox": True})()   # the app's settings reader, as the route passes it
    _switch(monkeypatch, "off")
    payload = routes.local_payload(settings)   # no show given: emptied (fail closed)
    assert not [marker for marker in CONVERSATION if marker in json.dumps(payload)]
    # the Local tab as the real one: no evidence or command either (the findings and audit rows keep theirs, as
    # /api/findings and /api/audit do, and as v1 serves them to the owner)
    assert not [marker for marker in QUOTED if marker in json.dumps(payload["local"])]
    assert TURN in json.dumps(routes.local_payload(settings, show=lambda value, keys: value))


def test_an_agents_process_holding_the_pairing_cookie_and_the_token_is_not_the_page(page, monkeypatch):
    """Review (Low): as /api/session already asks (X2), the page is a paired browser AND a process no agent started;
    an unsandboxed agent's script holding both the cookie and the token gets no conversation, even with on."""
    _switch(monkeypatch, "on")
    gate = load_blackbox("dashboard.session_gate")
    agents_script = gate.agent_hooks.Asker(4242, "/usr/bin/python3", "", "claude-code")
    monkeypatch.setattr(gate, "asker_of", lambda request: agents_script)
    for path in ("/api/local-activity", "/api/findings", "/api/audit"):
        assert not [marker for marker in CONVERSATION if marker in page(path)], path


@pytest.mark.parametrize("answer", [
    ({"kind": "prompt", "text": TURN}, {"kind": "prompt", "text": INPUT}),   # a tuple of rows
    {"actions": ({"kind": "prompt", "text": TURN}, {"kind": "prompt", "text": INPUT})},   # a tuple inside a row
])
def test_a_refused_read_empties_the_conversation_inside_a_tuple_of_rows_and_keeps_it_a_tuple(monkeypatch, answer):
    """Review (Low): the gate's field stripper walked dicts and lists only, so an answer holding a tuple of rows went
    out whole: the rows were not counted (``audit.holding``), so the gate was never asked, and not emptied
    (``audit.without``). Refused here (not the page, switch on), every row's text is emptied and the tuple stays."""
    _switch(monkeypatch, "on")
    _not_the_page(monkeypatch)
    gated = load_blackbox("dashboard.activity_routes").shown(None, "/api/agent-instances/detail", answer, frozenset({"text"}))
    rows = gated if isinstance(gated, tuple) else gated["actions"]
    assert isinstance(rows, tuple)
    assert [row["text"] for row in rows] == ["", ""]
    assert [row["kind"] for row in rows] == ["prompt", "prompt"]   # the rows themselves stay
