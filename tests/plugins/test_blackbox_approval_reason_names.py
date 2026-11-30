"""Approval reasons use the names the person sees, never internal ids (FIX-0587).

The question to confirm a weakening change read "Stop protecting claude-code" and "Turn off
fileaccess detection": the dashboard says "Claude Code" and "Sensitive file access".
"""

from __future__ import annotations

from plugins.blackbox.approvals import weakening
from plugins.blackbox.shields import files
from plugins.blackbox.shields.contract import ShieldMode


def test_stopping_an_agents_protection_names_the_agent(monkeypatch):
    monkeypatch.setattr(files.mode, "current", lambda: ShieldMode(enabled=True, options={}))
    [hooks] = weakening.JUDGES["/api/agent-hooks/protection"]({"kind": "claude-code", "enabled": False}, None)
    [agent] = weakening.JUDGES["/api/agents/protection"]({"targets": [{"kind": "hermes", "enabled": False}]}, None)
    assert hooks == "Stop protecting Claude Code" and agent == "Stop protecting Hermes agent"


def test_turning_off_a_detection_names_it_as_the_settings_page_does():
    body = {"categories": {"fileaccess": {"enabled": False}, "injection": {"min_severity": "high"}}}
    reasons = weakening.JUDGES["/api/settings"](body, weakening.Current())
    assert "Turn off Sensitive file access detection" in reasons
    assert "Flag Prompt injection only at high and above" in reasons
