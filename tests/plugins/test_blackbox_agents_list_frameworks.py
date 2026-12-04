"""The protected-agents list (``/api/agents``) names Hermes-style agents only (FIX-0583).

A coding agent's hook activity is written to its own log (``audit.claude-code.jsonl``), and the
list read every framework with a log, so ``{"framework": "claude-code"}`` sat beside the Hermes
row. Coding agents are listed by ``/api/agent-hooks``; this list leaves them out.
"""

from __future__ import annotations

import pytest

from plugins.blackbox import audit


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path))
    for name in ("audit.jsonl", "audit.claude-code.jsonl", "audit.openclaw.jsonl", "findings.codex.jsonl"):
        (tmp_path / name).write_text('{"event": "x"}\n', encoding="utf-8")
    return tmp_path


def test_coding_agents_are_left_to_their_own_list(home):
    listed = audit.local_active_frameworks()
    assert "hermes" in listed and "openclaw" in listed
    assert "claude-code" not in listed and "codex" not in listed
    assert "codex" not in audit.local_frameworks()
