"""The hook runner speaks the engine's v1 contract (engine SDK, DEC-283; design M5): ``hooks.event``.

Contracts:
- the runner posts an event to ``/api/v1/hooks/event``, and to the older ``/api/agent-hooks/event`` ONLY when the
  engine answers 404 there (an engine older than v1 during an upgrade); any other failure is not retried on the old
  route — it reaches the runner's own judgement, as before, inside the same deadline;
- the runner still proves the dashboard before it sends (DEC-176) and sends no token;
- ``/api/v1/hooks/event`` answers exactly what ``/api/agent-hooks/event`` answers, through the same handler with the
  same sender (DEC-144), and its contract route stays open to every scope (the handler proves its sender itself).
"""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from _blackbox_loader import load_blackbox
from _v1_app import as_plain_program, build_v1

judge_here = load_blackbox("agent_hooks.protect.judge_here")
identity = load_blackbox("agent_hooks.protect.identity")
BODY = {"agent": "claude-code", "event": "pre_tool", "tool_name": "Bash", "args": {"command": "ls"}}


class _Engine:
    """A stand-in engine on loopback: answers each path with the status the test gives, and records what came."""

    def __init__(self, statuses):
        self.statuses, self.seen = statuses, []
        engine = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                engine.seen.append((self.path, self.headers.get("x-blackbox-token"),
                                    json.loads(self.rfile.read(int(self.headers["content-length"])))))
                status = engine.statuses.get(self.path, 404)
                payload = json.dumps({"decision": "allow", "message": "", "recorded": True, "path": self.path}).encode()
                self.send_response(status)
                self.send_header("content-length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def log_message(self, *_args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"

    def close(self):
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture()
def proved(monkeypatch):
    calls = []
    monkeypatch.setattr(identity, "prove_dashboard", lambda url, lookup=None, body=None: calls.append(url))
    return calls


def test_the_runner_sends_to_v1_and_never_a_token(proved):
    engine = _Engine({judge_here.EVENT_ROUTE: 200})
    try:
        assert judge_here.ask(engine.url, BODY)["path"] == "/api/v1/hooks/event"
        assert [(path, token) for path, token, _ in engine.seen] == [("/api/v1/hooks/event", None)]
        assert engine.seen[0][2]["answer_by"] and proved == [engine.url]   # DEC-176 before sending
    finally:
        engine.close()


def test_an_engine_older_than_v1_is_asked_on_its_old_route(proved):
    engine = _Engine({judge_here.OLD_EVENT_ROUTE: 200})   # v1 answers 404
    try:
        assert judge_here.ask(engine.url, BODY)["path"] == "/api/agent-hooks/event"
        assert [path for path, _, _ in engine.seen] == ["/api/v1/hooks/event", "/api/agent-hooks/event"]
    finally:
        engine.close()


def test_any_other_failure_is_not_retried_on_the_old_route(proved):
    import urllib.error
    engine = _Engine({judge_here.EVENT_ROUTE: 503, judge_here.OLD_EVENT_ROUTE: 200})
    try:
        with pytest.raises(urllib.error.HTTPError):
            judge_here.ask(engine.url, BODY)
        assert [path for path, _, _ in engine.seen] == ["/api/v1/hooks/event"]
    finally:
        engine.close()


def test_the_v1_route_answers_as_the_old_one_through_the_same_handler(tmp_path, monkeypatch):
    v1 = build_v1(tmp_path, monkeypatch)
    agent_hooks = load_blackbox("agent_hooks")
    seen = []
    monkeypatch.setattr(agent_hooks, "answer_event", lambda body, sender: seen.append((body, sender)) or {
        "decision": "block", "message": "stopped", "recorded": True})
    as_plain_program(v1)
    new = v1.client.post("/api/v1/hooks/event", json=BODY)
    old = v1.client.post("/api/agent-hooks/event", json=BODY)
    assert new.status_code == old.status_code == 200 and new.json() == old.json()
    assert [body for body, _ in seen] == [BODY, BODY] and seen[0][1] == seen[1][1]   # the same sender proof
    route = next(each for each in load_blackbox("engine").contract.ROUTES if each.operation == "hooks.event")
    assert set(route.scopes) == {"owner", "agent", "unidentified"} and not route.changes
