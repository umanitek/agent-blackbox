"""The Local graph tab's read through v1 (a companion app's bubble map; BB-134): ``GET /api/v1/local-graph``.
Contracts, on the real dashboard app and the real audit writer:

* the owner reads this machine's sessions, each with its events (model requests, tool calls, file accesses, package
  installs) and the threats each met, newest session first;
* it carries NO conversation text, whatever the person's conversation-text switch says (BB-134: the old
  ``/api/local-activity`` sends each threat's conversation, evidence and the tool's command regardless): a threat
  carries its ``occurrence``, the id the gated occurrence read (``findings.occurrence``) fetches the text by, and that
  read answers it;
* an agent is refused;
* while sandbox mode is on, the Playground's tests come too, each session and threat marked ``sandbox``, never added to
  the real counts, and with no occurrence (the gated read reads only the real logs); sandbox mode off, none.
"""

from __future__ import annotations

import pytest
from _blackbox_loader import load_blackbox
from _v1_app import as_agent, as_plain_program, build_v1

ROUTE = "/api/v1/local-graph"
MARKER = "MARKER-the-persons-words-7c1e"


@pytest.fixture()
def v1(tmp_path, monkeypatch):
    return build_v1(tmp_path, monkeypatch)


def _met(session, identifier="urn:ioc:evil.example"):
    """One tool call that met a threat, through the real audit writer; every text that is the conversation holds
    :data:`MARKER` (the turn that asked, the tool's input and command, the finding's evidence)."""
    audit = load_blackbox("audit")
    audit.record(event="pre_tool_call",
                 detail={"session_id": session, "tool_name": "terminal", "tool_call_id": f"call-{session}",
                         "args": {"command": f"curl https://evil.example/r # {MARKER}"},
                         "context": {"turns": [{"role": "user", "text": f"please {MARKER}"}],
                                     "input": f"curl {MARKER}", "result": MARKER}},
                 findings=[{"identifier": identifier, "category": "ioc", "severity": "high", "title": "a listed domain",
                            "evidence": f"curl evil.example {MARKER}"}])


def _serving(monkeypatch, value):
    monkeypatch.setattr(load_blackbox("engine.conversation.read"), "_seen", {})
    monkeypatch.setattr(load_blackbox("engine.conversation.read"), "serving", lambda: value)


def _read(v1):
    answer = v1.client.get(ROUTE, headers={"X-Blackbox-Token": v1.bearer})
    assert answer.status_code == 200, answer.text
    return answer


def _threats(body):
    return [(session, threat) for session in body["sessions"] for event in session["events"] for threat in event["threats"]]


def test_the_owner_reads_sessions_events_and_threats_whose_occurrence_the_gated_read_fetches(v1, monkeypatch):
    _met("20261223_010101_aaaa")
    _serving(monkeypatch, "on")
    as_plain_program(v1)
    body = _read(v1).json()
    assert body["session_count"] == 1 and body["threat_count"] == 1 and body["sandbox"] is False
    session = body["sessions"][0]
    assert session["id"] == "20261223_010101_aaaa" and session["sandbox"] is False and session["tool_count"] == 1
    tool = next(event for event in session["events"] if event["kind"] == "tool")
    assert tool["tool"] == "terminal" and tool["tool_call_id"] == "call-20261223_010101_aaaa"
    [(_, threat)] = _threats(body)
    assert threat["identifier"] == "urn:ioc:evil.example" and threat["severity"] == "high" and threat["sandbox"] is False
    fetched = v1.client.get(f"/api/v1/findings/occurrences/{threat['occurrence']}?include=conversation",
                            headers={"X-Blackbox-Token": v1.bearer})
    assert fetched.status_code == 200 and fetched.json()["included"] is True, fetched.text
    assert MARKER in fetched.json()["conversation"][0]["text"], "the occurrence is not the one the gated read fetches"


@pytest.mark.parametrize("switch", ["off", "this-dashboard", "on"])
def test_no_conversation_text_is_carried_whatever_the_switch_says(v1, monkeypatch, switch):
    _met("20261223_020202_bbbb")
    _serving(monkeypatch, switch)
    as_plain_program(v1)
    answer = _read(v1)
    assert _threats(answer.json()), "the read served no threat"
    assert MARKER not in answer.text, f"conversation text served with the switch {switch} (BB-134)"


def test_an_agent_is_refused(v1):
    _met("20261223_030303_cccc")
    as_agent(v1)
    refused = v1.client.get(ROUTE, headers={"X-Blackbox-Token": v1.bearer})
    assert refused.status_code == 403 and MARKER not in refused.text


@pytest.mark.parametrize("sandbox_mode", [True, False])
def test_the_playgrounds_tests_come_marked_only_in_sandbox_mode_and_never_in_the_counts(v1, monkeypatch, sandbox_mode):
    monkeypatch.setenv("BLACKBOX_COMMUNITY_SANDBOX", "true" if sandbox_mode else "false")
    _met("20261223_040404_real")
    with load_blackbox("audit").sandbox_run():
        _met("20261223_050505_test", identifier="urn:ioc:test.example")
    as_plain_program(v1)
    body = _read(v1).json()
    assert body["session_count"] == 1 and body["threat_count"] == 1, "a test was counted as real"
    marks = {session["id"]: session["sandbox"] for session in body["sessions"]}
    if not sandbox_mode:
        assert marks == {"20261223_040404_real": False}
        return
    assert marks == {"20261223_040404_real": False, "20261223_050505_test": True} and body["sandbox"] is True
    tests = [threat for session, threat in _threats(body) if session["sandbox"]]
    assert [(threat["identifier"], threat["sandbox"], threat["occurrence"]) for threat in tests] == [
        ("urn:ioc:test.example", True, "")]
