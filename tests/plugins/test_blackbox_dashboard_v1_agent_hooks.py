"""A coding agent's hooks on v1: what the agents screen's coverage list reads and the switch that installs or removes
them (a companion app's Agents screen on the engine SDK, DEC-298).

The old answer is ``GET /api/agent-hooks``: per coding agent an ``agent_hooks.AgentRow`` — its hook ``config`` file, its
recent ``sessions`` (hashed ids: first, last, events, tools, blocked, too_late, folder, ended, sandboxed), its
``trust_note`` — and whether File Shield's sandbox still starts it (``sandboxed``). The old switch is
``POST /api/agent-hooks/protection`` ``{kind, enabled}``, judged by approvals' ``/api/agent-hooks/protection``: removing
an agent's hooks waits for the person, installing them applies at once. Contracts:

* ``agents.coverage`` carries each row's ``config``, ``sessions``, ``trust_note`` and ``sandboxed`` as the old answer;
* ``agents.set_hooks`` (``POST /api/v1/agents/coverage/{agent}/hooks`` ``{on}``) installs at once and answers what the
  old switch answered (target, note, trust_required); off is held (428, the old judge's words) and applies once
  approved; an unknown agent is 404, a bad body 400 naming ``on``, a failed install 400 with its words; an agent is
  refused.

``agent_hooks.rows`` and ``agent_hooks.set_protection`` are faked (they edit the person's agent configs).
"""

from __future__ import annotations

import pytest
from _blackbox_loader import load_blackbox
from _v1_app import as_agent, as_plain_program, build_v1

SESSION = {"id": "claude-code:aaaaaaaaaaaaaaaa", "first": 10.0, "last": 20.0, "events": 5, "tools": 3, "blocked": 1,
           "too_late": 0, "folder": "shop", "ended": False, "sandboxed": True}
HOOKS = "/api/v1/agents/coverage/claude-code/hooks"


@pytest.fixture()
def v1(tmp_path, monkeypatch):
    app = build_v1(tmp_path, monkeypatch)
    agent_hooks = load_blackbox("agent_hooks")
    row = agent_hooks.AgentRow("claude-code", "Claude Code", "hooked", "Hooks installed", "/home/me/.claude/settings.json",
                               20.0, 5, [SESSION], "Trust the hooks in /hooks once.")
    monkeypatch.setattr(agent_hooks, "rows", lambda: [row])
    monkeypatch.setattr(agent_hooks.tracking, "live", lambda: {"unprotected": []})
    monkeypatch.setattr(load_blackbox("shields"), "sandboxed_agents", lambda: frozenset({"claude-code"}))
    app.switched = []

    def switch(kind, enabled):
        app.switched.append((kind, enabled))
        return {"ok": True, "kind": kind, "target": "/home/me/.claude/settings.json", "enabled": enabled,
                "note": "", "trust_required": False}
    monkeypatch.setattr(agent_hooks, "set_protection", switch)
    return app


def _owner(v1):
    as_plain_program(v1)
    return {"X-Blackbox-Token": v1.bearer}


def _switch(v1, body, path=HOOKS):
    return v1.client.post(path, headers=_owner(v1), json=body)


def test_the_coverage_carries_the_config_the_sessions_the_trust_note_and_the_sandbox(v1):
    [item] = v1.client.get("/api/v1/agents/coverage", headers=_owner(v1)).json()["items"]
    assert item["config"] == "/home/me/.claude/settings.json"
    assert item["sessions"] == [SESSION]
    assert (item["trust_note"], item["sandboxed"]) == ("Trust the hooks in /hooks once.", True)


def test_installing_an_agents_hooks_applies_at_once_and_answers_what_the_old_switch_did(v1):
    done = _switch(v1, {"on": True})
    assert done.status_code == 200, done.json()
    assert done.json() == {"agent": "claude-code", "enabled": True, "target": "/home/me/.claude/settings.json",
                           "note": "", "trust_required": False}
    assert v1.switched == [("claude-code", True)]


def test_removing_an_agents_hooks_waits_for_the_person_then_applies_once_approved(v1):
    approvals = load_blackbox("approvals")
    held = _switch(v1, {"on": False})
    assert held.status_code == 428, held.json()
    assert "Stop protecting Claude Code" in held.json()["approval"]["summary"]   # the old route's judge's words
    assert v1.switched == []
    assert approvals.STORE.approve_confirmed(held.json()["approval"]["id"])
    done = _switch(v1, {"on": False})
    assert done.status_code == 200 and done.json()["enabled"] is False and v1.switched == [("claude-code", False)]


def test_an_unknown_agent_a_bad_body_and_a_failed_install_are_refused(v1, monkeypatch):
    assert _switch(v1, {"on": True}, "/api/v1/agents/coverage/not-an-agent/hooks").status_code == 404
    bad = _switch(v1, {"on": "yes"})
    assert bad.status_code == 400 and bad.json()["error"]["param"] == "on"
    monkeypatch.setattr(load_blackbox("agent_hooks"), "set_protection",
                        lambda kind, enabled: {"ok": False, "kind": kind, "target": "", "enabled": enabled,
                                               "note": "the settings file is not JSON", "trust_required": False})
    failed = _switch(v1, {"on": True})
    assert failed.status_code == 400 and "the settings file is not JSON" in failed.json()["error"]["message"]


def test_an_agent_is_refused_the_switch(v1):
    as_agent(v1)
    assert v1.client.post(HOOKS, json={"on": False}).status_code == 403
    assert v1.switched == []
