"""The agent-instance routes send a kept prompt's text only as the conversation-text switch allows (DEC-290's one
gate, ``engine.conversation``; the security review: the instance detail and the history export skipped it).

``POST /api/agent-instances/detail`` and ``POST /api/agent-instances/export`` (dashboard/agent_hooks_routes) answer the
text of the prompts the person chose to keep (``agent_hooks.prompt_text``). The session token alone let them out,
whatever the switch said, and no read was audited. Contracts, as the old activity reads keep them
(``dashboard.activity_routes.shown``):

* switch ``off``: neither route sends a prompt's text, and no conversation-read audit row is written; the rest of the
  record stays (the instance, every timeline entry);
* ``this-dashboard`` or ``on``: Blackbox's own page (a paired browser) gets it, and the conversation-read audit row
  (the route and how many entries it served, never the text) is written BEFORE the answer: when it can not be written,
  the text is not served;
* any other holder of the session token gets none, even with ``on``.
"""

from __future__ import annotations

import json

import pytest

from plugins.blackbox import agent_hooks, audit
from plugins.blackbox.agent_hooks import observe, prompt_text, tracking
from plugins.blackbox.agent_hooks.instances import store
from plugins.blackbox.agent_hooks.protect import events, runner
from plugins.blackbox.dashboard import server, session_gate
from plugins.blackbox.engine.conversation import read as conversation_read, setting as conversation_setting
from plugins.blackbox.kernel import settings

MARKER = "MARK-prompt-7e2"
READ_EVENT = "sdk.conversation_read"


@pytest.fixture(autouse=True)
def _fresh(monkeypatch, tmp_path):
    store.reset()
    monkeypatch.setattr(observe.platform, "process_table", lambda: "")
    monkeypatch.setattr(observe.platform, "process_environment", lambda pid: "")
    monkeypatch.setattr(observe.platform, "process_variable", lambda pid, name: "")
    monkeypatch.setattr(agent_hooks, "_home", lambda: tmp_path)
    monkeypatch.setattr(prompt_text, "_last_expiry", 0.0)
    monkeypatch.setattr(conversation_read, "_seen", {})   # repeat reads within the hour share one row
    tracking._seen.update(at=0.0, table={}, running=[], pids=frozenset(), new_profiles=False)
    assert settings.write_settings({"agent_activity": {"record_prompt_text": True}})["ok"]
    store.reset()
    events.record_event(runner.summary("claude-code", "prompt", {"session_id": "g1", "cwd": "/w/app",
                                                                 "prompt": f"Please ship {MARKER} today"}))
    yield
    store.reset()


@pytest.fixture
def post():
    pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient
    client = TestClient(server.create_app(), base_url="http://127.0.0.1:9700")   # never `with`: no start-up loops
    token = {"X-Blackbox-Token": client.get("/api/session").json()["token"]}
    return lambda path, body=None: client.post(path, json=body, headers=token)


def _key() -> str:
    return next(item.key for item in store.all_instances() if item.kind == "session")


def _switch(monkeypatch, serve: str) -> None:
    monkeypatch.setattr(conversation_setting, "serving", lambda now=None: serve)


def _reads() -> list[dict]:
    return [row for row in audit.read_audit(limit=200) if row.get("event") == READ_EVENT]


def test_with_the_switch_off_the_instance_detail_sends_no_prompt_text_and_writes_no_read(post, monkeypatch):
    _switch(monkeypatch, "off")
    answer = post("/api/agent-instances/detail", {"key": _key()})
    assert answer.status_code == 200 and MARKER not in answer.text
    assert [row["kind"] for row in answer.json()["actions"]] == ["prompt"]   # the entry itself stays
    assert _reads() == []


def test_this_dashboard_serves_the_page_the_detail_text_after_its_audit_row(post, monkeypatch):
    _switch(monkeypatch, "this-dashboard")
    answer = post("/api/agent-instances/detail", {"key": _key()})
    assert MARKER in answer.text
    rows = _reads()
    assert [(row["detail"]["kind"], row["detail"]["route"], row["detail"]["count"]) for row in rows] == [
        ("old-route", "/api/agent-instances/detail", "1")]
    assert MARKER not in json.dumps(rows)


def test_the_detail_text_is_not_served_when_its_audit_row_can_not_be_written(post, monkeypatch):
    _switch(monkeypatch, "on")
    monkeypatch.setattr(audit, "record_strict", lambda event, detail: False)
    answer = post("/api/agent-instances/detail", {"key": _key()})
    assert answer.status_code == 200 and MARKER not in answer.text


def test_with_on_a_token_holder_that_is_not_the_page_gets_no_detail_text(post, monkeypatch):
    _switch(monkeypatch, "on")
    monkeypatch.setattr(session_gate, "paired_browser", lambda request: False)
    assert MARKER not in post("/api/agent-instances/detail", {"key": _key()}).text
    assert _reads() == []


def test_with_the_switch_off_the_history_export_sends_no_prompt_text_and_writes_no_read(post, monkeypatch):
    _switch(monkeypatch, "off")
    answer = post("/api/agent-instances/export")
    assert answer.status_code == 200 and MARKER not in answer.text
    exported, = answer.json()["instances"]
    assert exported["instance"]["key"] == _key() and [row["kind"] for row in exported["actions"]] == ["prompt"]
    assert _reads() == []


def test_this_dashboard_serves_the_page_the_export_text_after_its_audit_row(post, monkeypatch):
    _switch(monkeypatch, "this-dashboard")
    assert MARKER in post("/api/agent-instances/export").text
    rows = _reads()
    assert [(row["detail"]["kind"], row["detail"]["route"], row["detail"]["count"]) for row in rows] == [
        ("old-route", "/api/agent-instances/export", "1")]
    assert MARKER not in json.dumps(rows)


def test_the_export_text_is_not_served_when_its_audit_row_can_not_be_written(post, monkeypatch):
    _switch(monkeypatch, "on")
    monkeypatch.setattr(audit, "record_strict", lambda event, detail: False)
    answer = post("/api/agent-instances/export")
    assert answer.status_code == 200 and MARKER not in answer.text


def test_with_on_a_token_holder_that_is_not_the_page_gets_no_export_text(post, monkeypatch):
    _switch(monkeypatch, "on")
    monkeypatch.setattr(session_gate, "paired_browser", lambda request: False)
    assert MARKER not in post("/api/agent-instances/export").text
    assert _reads() == []
