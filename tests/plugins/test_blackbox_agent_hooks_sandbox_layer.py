"""An agent's hook switch and its sandbox are said apart (FIX-0581).

After "Stop protecting" a coding agent its hooks were gone and the agent list said ``off``, while
its command still started it inside Blackbox's sandbox: the sandbox is File Shield's own switch,
and nothing said so. Each agent row now says whether the sandbox still runs it, and the request
to stop an agent's hooks says, before the person confirms, that its sandbox stays on.
"""

from __future__ import annotations


from plugins.blackbox import agent_hooks
from plugins.blackbox.approvals import weakening
from plugins.blackbox.dashboard import server
from plugins.blackbox.shields import files
from plugins.blackbox.shields.contract import ShieldMode
from _dashboard_token import dashboard_client

OFF_ROW = agent_hooks.AgentRow("claude-code", "Claude Code", "off", "Not protected.", "~/.claude/settings.json", None, 0)
STOP = {"kind": "claude-code", "enabled": False}


def _sandbox(monkeypatch, sandboxed: tuple[str, ...]) -> None:
    monkeypatch.setattr(files.mode, "current", lambda: ShieldMode(enabled=True, options={"sandboxed": sandboxed}))
    monkeypatch.setattr(agent_hooks, "rows", lambda: [OFF_ROW])


def _listed() -> dict:
    client = dashboard_client(server.create_app(), base_url="http://127.0.0.1")
    return client.get("/api/agent-hooks").json()["agents"][0]


def test_an_agent_whose_hooks_are_off_but_runs_in_the_sandbox_says_so(monkeypatch):
    _sandbox(monkeypatch, ("claude-code",))
    row = _listed()
    assert row["state"] == "off" and row["sandboxed"] is True
    [reason] = weakening.JUDGES["/api/agent-hooks/protection"](STOP, None)
    assert reason.startswith("Stop protecting Claude Code") and "sandbox stays on" in reason


def test_an_agent_outside_the_sandbox_says_nothing_of_it(monkeypatch):
    _sandbox(monkeypatch, ())
    assert _listed()["sandboxed"] is False
    assert weakening.JUDGES["/api/agent-hooks/protection"](STOP, None) == ["Stop protecting Claude Code"]
