"""The hook runner and the dashboard's hook route read ONE payload limit (FIX-PENDING-fdc4db).

The runner reads a pre-tool payload up to the limit the person chose (``hook_payload_limit_mb``,
16 MiB by default), but the route refused any event over 1 MiB, and the runner sent JSON escaped
to ASCII (up to six times the size of the text it read). An event between the two limits was
refused by the dashboard, taken for "the dashboard did not answer", and judged by the runner's
fallback instead. These tests send the runner's own request (``judge_here.ask``) to the real route.
"""

from __future__ import annotations

import io
import urllib.request

import pytest
from fastapi.testclient import TestClient

from plugins.blackbox.agent_hooks.protect import identity, judge_here
from plugins.blackbox.dashboard import agent_hooks_routes, server


class _Reply(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *exc) -> None:
        self.close()


@pytest.fixture
def runner_to_route(monkeypatch):
    """``judge_here.ask`` with its two HTTP requests answered by the real dashboard app in-process."""
    monkeypatch.setattr(identity, "prove_dashboard", lambda url, lookup=None, body=None: None)   # this test's own listener, proven (the proof: test_blackbox_hook_runner_dashboard_identity)
    client = TestClient(server.create_app(), base_url="http://127.0.0.1")

    def urlopen(request, timeout=None):
        if isinstance(request, str):   # GET /api/session
            answer = client.get(request.removeprefix("http://127.0.0.1"))
        else:
            answer = client.post(request.full_url.removeprefix("http://127.0.0.1"), content=request.data,
                                 headers=dict(request.header_items()))
        if answer.status_code != 200:
            raise urllib.error.HTTPError(request if isinstance(request, str) else request.full_url,
                                         answer.status_code, "refused", {}, None)
        return _Reply(answer.content)

    monkeypatch.setattr(judge_here, "_direct", lambda: type("Direct", (), {"open": staticmethod(urlopen)})())
    return lambda body: judge_here.ask("http://127.0.0.1", body)


def _event(command: str) -> dict:
    return {"agent": "claude-code", "event": "pre_tool", "session": "s", "cwd": "/tmp",
            "tool_name": "terminal", "args": {"command": command}}


def test_an_event_the_runner_read_whole_is_judged_by_the_dashboard(runner_to_route):
    padded = "echo hello # " + "é" * 1_000_000   # 2 MB as read, 6 MB if escaped to ASCII; the limit is 16 MiB
    answer = runner_to_route(_event(padded))
    assert answer.get("decision") in ("allow", "block")


def test_the_route_reads_the_persons_limit_and_no_more():
    assert agent_hooks_routes.event_limit_bytes() == 16 * 1024 * 1024 + agent_hooks_routes.EVENT_ENVELOPE_BYTES
    client = TestClient(server.create_app(), base_url="http://127.0.0.1")
    client.headers["X-Blackbox-Token"] = client.get("/api/session").json()["token"]
    over = "x" * (agent_hooks_routes.event_limit_bytes() + 1)
    assert client.post("/api/agent-hooks/event", content=over.encode()).status_code == 400
