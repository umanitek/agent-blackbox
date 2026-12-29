"""The dashboard's assistant resumes only a session this dashboard's own turns started (review, Low).

``dashboard.assistant.runner.ask`` passed any well-formed session id on as ``--resume``: a caller of the chat route
(or a shield's AI Analyst) could name another session of the managed profile — one a terminal ``blackbox chat`` or an
earlier person's turn left — and the assistant went on from that conversation, its earlier questions and answers in
the model's context. Now only an id one of this process's own turns was answered with is resumed; any other starts a
new session, and the answer carries that session's id.
"""

from __future__ import annotations

import subprocess

import pytest

from plugins.blackbox.dashboard.assistant import runner


@pytest.fixture
def turns(monkeypatch):
    """Each turn's argv; Hermes answers with session id "s-<n>" for a new session, or the one resumed."""
    seen: list[list[str]] = []
    started = getattr(runner, "_started", None)
    if started is not None:
        started.clear()   # each test starts with no session of its own

    def fake_run(argv, **kwargs):
        seen.append(list(argv))
        resumed = next((part.split("=", 1)[1] for part in argv if part.startswith("--resume=")), "")
        return subprocess.CompletedProcess(argv, 0, stdout="An answer.", stderr=f"session_id: {resumed or f's-{len(seen)}'}\n")
    monkeypatch.setattr(runner.subprocess, "run", fake_run)
    return seen


def _resumed(argv: list[str]) -> str:
    return next((part.split("=", 1)[1] for part in argv if part.startswith("--resume=")), "")


def test_a_session_this_dashboard_never_started_is_not_resumed(turns):
    payload, status = runner.ask("what did they ask before?", session_id="20261224_120000_abcdef")
    assert status == 200 and _resumed(turns[-1]) == ""
    assert payload["session_id"] == "s-1"   # a new session, its own id


def test_a_session_this_dashboard_started_is_resumed(turns):
    first, _status = runner.ask("first question")
    runner.ask("and then?", session_id=first["session_id"])
    assert _resumed(turns[-1]) == first["session_id"]
