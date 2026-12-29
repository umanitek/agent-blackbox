"""OpenClaw against an engine older than its SDK needs, end to end (the Linux live proof of U2, HIGH): the real verdict
client and the real SDK connect() against a stand-in engine on loopback. Too old: asked on its old route
(/api/guard/verdict), never refused outright. After an upgrade (it reports a version the SDK accepts), the next call
connects again and asks /api/v1/check: a failed connection is not kept.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
TSX = str(REPO / "node_modules/.bin/tsx") if (REPO / "node_modules/.bin/tsx").exists() else shutil.which("tsx")
LEGACY = {"findings": [], "blocked": [], "decision": "", "message": "legacy"}
V1 = {"decision": "allow", "checked": True, "findings": [], "message": "v1"}


class _Engine:
    def __init__(self):
        self.version, self.seen = "1.0.0", []
        engine = self

        class Handler(BaseHTTPRequestHandler):
            def _answer(self, status, body):
                payload = json.dumps(body).encode()
                self.send_response(status)
                self.send_header("content-type", "application/json")
                self.send_header("content-length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def do_GET(self):
                engine.seen.append(("GET", self.path.split("?")[0]))
                self._answer(200, {"state": "on", "api": "v1", "engine_version": engine.version, "home": "",
                                   "instance_id": "i-1"})

            def do_POST(self):
                self.rfile.read(int(self.headers.get("content-length") or 0))
                engine.seen.append(("POST", self.path))
                self._answer(200, V1 if self.path == "/api/v1/check" else LEGACY)

            def log_message(self, *_args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()


HARNESS = """
import { VerdictClient } from "%(client)s";
const client = new VerdictClient("http://127.0.0.1:%(port)d", { prove: () => "unchecked" }, 4000);
const out = [];
for (const step of [1, 2]) out.push((await client.ask("exec", { command: "ls" }))?.message ?? null);
process.stdout.write(JSON.stringify(out) + "\\n");
// the stand-in upgrades between the two halves (Python waits for this line)
await new Promise((resolve) => process.stdin.once("data", resolve));
out.length = 0;
out.push((await client.ask("exec", { command: "ls" }))?.message ?? null);
process.stdout.write(JSON.stringify(out) + "\\n");
"""


@pytest.mark.skipif(TSX is None, reason="tsx runs the plugin's TypeScript (npm install in the main checkout)")
def test_a_too_old_engine_is_asked_on_its_old_route_and_an_upgrade_takes(tmp_path):
    engine = _Engine()
    home = tmp_path / "home"
    home.mkdir()
    (home / "engine.json").write_text(json.dumps({"api": "v1", "engine_version": "1.0.0", "port": engine.port, "pid": 1,
                                                  "started_at": 0, "instance_id": "i-1"}), encoding="utf-8")
    script = tmp_path / "harness.mts"
    script.write_text(HARNESS % {"client": (REPO / "integrations/openclaw/src/verdictClient.ts").as_uri(),
                                 "port": engine.port}, encoding="utf-8")
    env = {**{name: value for name, value in os.environ.items() if not name.startswith(("BLACKBOX_", "HERMES_"))},
           "HOME": str(tmp_path), "BLACKBOX_HOME": str(home)}
    child = subprocess.Popen([TSX, str(script)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                             text=True, env=env)
    try:
        line = child.stdout.readline()
        assert line, child.stderr.read()[-2000:] if child.poll() is not None else "no answer from the harness"
        first = json.loads(line)
        assert first == ["legacy", "legacy"], first   # too old: its old route, every call, never refused
        engine.version = "1.10.0"                      # the engine upgraded to the oldest the SDK accepts
        child.stdin.write("go\n")
        child.stdin.flush()
        second = json.loads(child.stdout.readline())
        assert second == ["v1"], second               # connected again: the failed connection was not kept
    finally:
        child.kill()
        child.communicate(timeout=10)
        engine.server.shutdown()
    assert ("POST", "/api/v1/check") in engine.seen and ("POST", "/api/guard/verdict") in engine.seen


#: What a REAL installed 1.9.1 / 1.9.2 engine answers (captured from blackbox-v1.9.1 and blackbox-v1.9.2's own app,
#: 2026-12-23; LES-145: real answers verbatim, LES-PENDING-ba087f: a fallback keyed on the statuses the oldest
#: server really gives). Its gate refuses every /api/v1 path before any router: a bare 403, no v1 error envelope;
#: it writes no engine.json; its old verdict route answers.
OLD_GATE = (403, {"error": "missing or invalid session token"})


class _ReleasedEngine:
    """A stand-in that answers exactly as the released 1.9.1 / 1.9.2 engines do (:data:`OLD_GATE`)."""

    def __init__(self):
        self.seen = []
        engine = self

        class Handler(BaseHTTPRequestHandler):
            def _answer(self, status, body):
                payload = json.dumps(body).encode()
                self.send_response(status)
                self.send_header("content-type", "application/json")
                self.send_header("content-length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def do_GET(self):
                engine.seen.append(("GET", self.path.split("?")[0]))
                self._answer(*OLD_GATE)

            def do_POST(self):
                self.rfile.read(int(self.headers.get("content-length") or 0))
                engine.seen.append(("POST", self.path))
                self._answer(200, LEGACY) if self.path == "/api/guard/verdict" else self._answer(*OLD_GATE)

            def log_message(self, *_args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()


ONE_CALL = """
import { VerdictClient } from "%(client)s";
const client = new VerdictClient("http://127.0.0.1:%(port)d", { prove: () => "unchecked" }, 4000);
const out = [];
for (const step of [1, 2]) { const v = await client.ask("exec", { command: "ls" }); out.push(typeof v === "string" ? v : v?.message ?? null); }
process.stdout.write(JSON.stringify(out) + "\\n");
"""


@pytest.mark.skipif(TSX is None, reason="tsx runs the plugin's TypeScript (npm install in the main checkout)")
def test_a_released_1_9_engine_is_asked_on_its_old_route_never_refused_and_never_skipped(tmp_path):
    """BB-118: OpenClaw updated to the v1 SDK while the installed engine is 1.9.1 or 1.9.2. It must neither refuse every
    call nor drop to its own checks while the engine's old verdict route answers: it asks that route."""
    engine = _ReleasedEngine()
    home = tmp_path / "home"
    home.mkdir()   # no engine.json: a 1.9 install writes none
    script = tmp_path / "one_call.mts"
    script.write_text(ONE_CALL % {"client": (REPO / "integrations/openclaw/src/verdictClient.ts").as_uri(),
                                  "port": engine.port}, encoding="utf-8")
    env = {**{name: value for name, value in os.environ.items() if not name.startswith(("BLACKBOX_", "HERMES_"))},
           "HOME": str(tmp_path), "BLACKBOX_HOME": str(home)}
    try:
        done = subprocess.run([TSX, str(script)], capture_output=True, text=True, env=env, timeout=60,
                              check=False)
        assert done.returncode == 0, done.stderr[-2000:]
        answers = json.loads(done.stdout.splitlines()[-1])
    finally:
        engine.server.shutdown()
    assert answers == ["legacy", "legacy"], (answers, engine.seen)
