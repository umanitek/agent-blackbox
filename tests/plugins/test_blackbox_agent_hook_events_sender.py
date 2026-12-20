"""A hook event sent by a program that is not a hook runner is answered but never recorded as the agent's activity.

Security finding (LOOP-002 cycle 6, gap G2.2; scorecard M-A7's second half): ``/api/session`` hands the
dashboard token to any local program, and ``POST /api/agent-hooks/event`` checks only that token.
Whatever the body says is believed: ``agent_hooks.protect.events`` writes it to the agent's state
(``events``, ``last_event``, sessions, a sticky ``sandboxed`` flag, ``ended`` on a ``stop``) and to the
audit log as an allowed, completed ``post_tool_call``. So a program can:

* make an agent whose hooks never ran read "connected" for 15 minutes;
* mark a session as sandboxed that never ran in the sandbox;
* write "allowed and completed" records that never happened (LES-142: only a real completed call is
  evidence), or close a real session with a ``stop``.

Contract (mechanism-agnostic): a POST whose sender is not a hook runner (here the test client, which
no process holds) still gets its verdict (answering stays fail-open, and
``test_blackbox_agent_hooks_routes.py`` keeps that) but leaves no trace in the agent's state or audit
log. Red on fcc7e81d31.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from plugins.blackbox import agent_hooks
from plugins.blackbox.dashboard import server


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("HERMES_HOME", str(tmp_path / ".hermes"))
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / ".hermes" / "blackbox"))
    (tmp_path / ".hermes" / "blackbox").mkdir(parents=True)
    (tmp_path / ".claude").mkdir()   # Claude Code is on this machine by its folder, not by a program on PATH a CI runner lacks
    app = TestClient(server.create_app(), base_url="http://127.0.0.1")
    app.headers["X-Blackbox-Token"] = app.get("/api/session").json()["token"]   # what any local program gets
    return app


def _forge(client: TestClient, tmp_path: Path, **event) -> int:
    body = {"agent": "claude-code", "session": "forged-session", "cwd": str(tmp_path), "tool_name": "terminal",
            "args": {"command": "ls"}, "pid": 1, **event}
    return client.post("/api/agent-hooks/event", json=body).status_code


def _claude_row() -> dict:
    return next(dict(vars(row)) for row in agent_hooks.rows() if row.id == "claude-code")


def test_a_forged_event_is_answered_but_not_recorded(client, tmp_path):
    assert _forge(client, tmp_path, event="pre_tool") == 200
    assert _forge(client, tmp_path, event="post_tool", sandboxed=True) == 200
    assert agent_hooks.settle(5.0)
    row = _claude_row()
    assert row["events"] == 0 and not row["sessions"], f"a program with only the token wrote the agent's activity: {row}"


def test_a_forged_completed_call_leaves_no_audit_record(client, tmp_path):
    _forge(client, tmp_path, event="post_tool")
    assert agent_hooks.settle(5.0)
    written = [path for path in (tmp_path / ".hermes").rglob("*")
               if path.is_file() and "post_tool_call" in path.read_text(encoding="utf-8", errors="replace")]
    assert written == [], f"a call that never ran was recorded as allowed and completed in {written}"
