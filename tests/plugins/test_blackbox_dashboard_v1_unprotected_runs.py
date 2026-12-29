"""The agents screen's live view through v1, whole: the agent processes running with no Blackbox session, and each
instance's product name (engine SDK M2; DEC-298).

The live view drew both from the old ``/api/agent-instances/live`` tree (``unprotected`` and each product's ``name``),
and v1 had only a count per agent kind (``AgentCoverage.unprotected_runs``) and the agent's id. Contracts:
- ``GET /api/v1/agents/unprotected`` (owner only): one ``AgentUnprotectedRun`` per process running with no session —
  its pid, agent and product name, launch, profile, start, folder and the reason in plain words;
- every ``AgentInstance`` carries ``agent_name``, the product's name ("Claude Code", "Hermes").
Red on the branch before the contract carried them.
"""

from __future__ import annotations

import os

import pytest
from _blackbox_loader import load_blackbox
from _v1_app import as_plain_program, build_v1

from tests.plugins.test_blackbox_dashboard_v1_instances import A, _instances


@pytest.fixture()
def v1(tmp_path, monkeypatch):
    return build_v1(tmp_path, monkeypatch)


def _owner(v1, path):
    as_plain_program(v1)
    return v1.client.get(path, headers={"X-Blackbox-Token": v1.bearer})


RUN = {"pid": 4242, "agent": "gemini-cli", "name": "Gemini CLI", "launch": "interactive", "profile": "/Users/me/.gemini",
       "started": 12.5, "status": "unprotected", "folder": "/Users/me/site", "reason": "started with hooks off"}


def test_the_owner_reads_each_process_running_with_no_session(v1, monkeypatch):
    tracking = load_blackbox("agent_hooks").tracking
    monkeypatch.setattr(tracking, "live", lambda: {"unprotected": [dict(RUN)], "products": []})
    answer = _owner(v1, "/api/v1/agents/unprotected")
    assert answer.status_code == 200, answer.text
    assert answer.json()["items"] == [{"pid": 4242, "agent": "gemini-cli", "name": "Gemini CLI", "launch": "interactive",
                                       "profile": "/Users/me/.gemini", "started": 12.5, "folder": "/Users/me/site",
                                       "reason": "started with hooks off"}]


def test_an_agent_can_not_read_the_unprotected_processes(v1):
    v1.caller["asker"] = v1.asker(pid=os.getpid(), program="/usr/bin/claude", signer="", agent="claude-code", read=True)
    assert v1.client.get("/api/v1/agents/unprotected").status_code == 403


def test_every_instance_carries_its_products_name(v1):
    _instances(v1)
    items = _owner(v1, "/api/v1/agents/instances").json()["items"]
    assert {item["agent_name"] for item in items} == {"Claude Code"}
    assert _owner(v1, f"/api/v1/agents/instances/{A}").json()["agent_name"] == "Claude Code"
