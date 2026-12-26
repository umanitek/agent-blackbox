"""An ordinary program on Blackbox's port is an engine that is not there, and a refused agent name says what to do.

BB-300: with a web page answering on the engine's port, ``connect()`` raised an error its documentation does not name
("the engine's answer is not JSON"), so a guarded agent got no verdict at all. BB-298: every call of a bot whose name was
never registered was refused with the one word "refused".

Contracts, for the Python and the TypeScript client alike:
* a program that answers like no engine (a page, a 404, a redirect, someone else's JSON) leaves a client that is not
  running and says "another program"; ``check()`` follows ``on_unavailable`` and no call gets a credential, also when the
  home's record names that port and an owner key waits;
* a program that answers LIKE an engine and can not prove it is still an error of ``connect()``;
* Blackbox's own commands still say a program on the port is not trusted (BB-201);
* the verdict of a refused name says the name, how to register it and how to free it, in the client's own words.
"""

from __future__ import annotations

import http.server
import json
import subprocess
import sys
import threading
from pathlib import Path

import pytest
from _node_check import node

from plugins.blackbox.kernel import bundled_sdk, constants

SDK = Path(__file__).resolve().parents[2] / "plugins" / "blackbox" / "sdk"
if str(SDK / "python") not in sys.path:
    sys.path.insert(0, str(SDK / "python"))

import blackbox
from blackbox import discovery, errors
from blackbox.testing import FakeEngine

TS_INDEX = (SDK / "typescript" / "dist" / "index.js").as_uri()
PAGES = {
    "a page": (200, "text/html", "<h1>My site</h1>"),
    "an empty page": (200, "text/html", ""),
    "no such page": (404, "text/html", "<h1>Not found</h1>"),
    "a sign-in redirect": (302, "text/html", ""),
    "another service": (200, "application/json", '{"service": "photos"}'),
    "another service's 404": (404, "application/json", '{"detail": "Not Found"}'),
}


@pytest.fixture()
def site():
    """An ordinary web server on a loopback port: ``site.answer`` is what it gives, ``site.asked`` what it was sent."""
    class Site(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            server.asked.append(dict(self.headers))
            self.rfile.read(int(self.headers.get("Content-Length") or 0))
            status, kind, text = server.answer
            self.send_response(status)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(text.encode())))
            if status == 302:
                self.send_header("Location", "/login")
            self.end_headers()
            self.wfile.write(text.encode())

        do_POST = do_GET

        def log_message(self, *_args):
            """Quiet."""

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Site)
    server.answer, server.asked = PAGES["a page"], []
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server
    server.shutdown()
    server.server_close()
    thread.join(10)


def _node(script: str, tmp_path: Path) -> dict:
    done = subprocess.run([node(), "--input-type=module", "-e", script], capture_output=True, text=True, timeout=90,
                          check=False, cwd=tmp_path)
    assert done.returncode == 0, done.stderr
    return json.loads(done.stdout.strip().splitlines()[-1])


@pytest.mark.parametrize("page", PAGES)
@pytest.mark.parametrize("as_agent", [True, False])
def test_an_ordinary_site_on_the_port_is_an_engine_that_is_not_there(site, tmp_path, page, as_agent):
    site.answer = PAGES[page]
    bb = blackbox.connect(port=site.server_port, as_agent=as_agent, environ={"HOME": str(tmp_path)}, read_retries=0)
    assert not bb.running and bb.why_not_running == "another program" and bb.health().state == "off"
    for choice in ("allow", "block"):
        verdict = bb.check("bash", {"command": "ls"}, on_unavailable=choice)
        assert (verdict.decision, verdict.checked, verdict.reason) == (choice, False, "engine_not_running")
    with pytest.raises(errors.EngineNotRunning, match="another program"):
        bb.findings.list()


def test_the_typescript_client_says_the_same(site, tmp_path):
    seen = {}
    for page, answer in PAGES.items():
        site.answer = answer
        seen[page] = _node(f"""
          import {{ connect, EngineNotRunning }} from {json.dumps(TS_INDEX)};
          const rows = [];
          for (const asAgent of [true, false]) {{
            const bb = await connect({{ port: {site.server_port}, asAgent, env: {{ HOME: {json.dumps(str(tmp_path))} }}, readRetries: 0 }});
            const allow = await bb.check("bash", {{ command: "ls" }}), block = await bb.check("bash", {{}}, {{ onUnavailable: "block" }});
            const thrown = await bb.findings.list().then(() => "nothing", (e) => e instanceof EngineNotRunning ? e.code : String(e));
            rows.push([bb.running, bb.whyNotRunning, (await bb.health()).state, allow.decision, block.decision, allow.checked, allow.reason, thrown]);
          }}
          console.log(JSON.stringify({{ rows }}));""", tmp_path)["rows"]
    expected = [False, "another program", "off", "allow", "block", False, "engine_not_running", "engine_not_running"]
    assert seen == {page: [expected, expected] for page in PAGES}


def _home_that_names(port: int):
    """A real engine home whose record names *port*, where the engine has gone and something else answers."""
    engine = FakeEngine()
    engine.__enter__()
    record = engine.home / discovery.RECORD_FILE
    data = json.loads(record.read_text(encoding="utf-8"))
    data["port"] = port
    record.write_text(json.dumps(data), encoding="utf-8")
    return engine


def test_with_an_owner_key_waiting_the_site_is_told_nothing_and_the_commands_do_not_trust_it(site, tmp_path, monkeypatch):
    engine = _home_that_names(site.server_port)
    try:
        bb = blackbox.connect(home=engine.home, read_retries=0)
        assert not bb.running and bb.why_not_running == "another program" and bb.scope == "owner"
        assert bb.check("bash", {"command": "ls"}).reason == "engine_not_running"
        ts = _node(f"""
          import {{ connect }} from {json.dumps(TS_INDEX)};
          const bb = await connect({{ home: {json.dumps(str(engine.home))}, readRetries: 0 }});
          console.log(JSON.stringify([bb.running, bb.whyNotRunning, bb.scope, (await bb.check("bash", {{}})).reason]));""", tmp_path)
        assert ts == [False, "another program", "owner", "engine_not_running"]
        assert site.asked and not [name for headers in site.asked for name in headers if "token" in name.lower() or "authorization" in name.lower()]

        monkeypatch.setattr(constants, "blackbox_home", lambda: engine.home)
        with pytest.raises(bundled_sdk.client().errors.BlackboxError) as unusable:
            bundled_sdk.connect()
        assert bundled_sdk.why_unusable(unusable.value).startswith("NOT trusted")
    finally:
        engine.__exit__(None, None, None)


def test_a_program_that_answers_a_bare_500_may_be_a_broken_engine_so_a_check_blocks(site, tmp_path):
    site.answer = (500, "text/plain", "Internal Server Error")
    bb = blackbox.connect(port=site.server_port, as_agent=True, environ={"HOME": str(tmp_path)})
    verdict = bb.check("bash", {"command": "ls"}, on_unavailable="allow")
    assert bb.why_not_running == "connection lost" and (verdict.decision, verdict.reason) == ("block", "engine_connection_lost")
    ts = _node(f"""
      import {{ connect }} from {json.dumps(TS_INDEX)};
      const bb = await connect({{ port: {site.server_port}, asAgent: true, env: {{ HOME: {json.dumps(str(tmp_path))} }} }});
      const verdict = await bb.check("bash", {{}}, {{ onUnavailable: "allow" }});
      console.log(JSON.stringify([bb.whyNotRunning, verdict.decision, verdict.reason]));""", tmp_path)
    assert ts == ["connection lost", "block", "engine_connection_lost"]


def test_a_refused_name_says_how_to_register_it_and_never_repeats_the_answer(tmp_path):
    expected = ("custom:my-bot", "not registered for this program", "without", "forget-agent my-bot")
    with FakeEngine() as engine:
        engine.fail_next("check.run", times=2, status=403, code="agent_not_trusted")
        verdict = blackbox.connect(home=engine.home, as_agent=True).agent("my-bot").check("bash", {"command": "echo hello"})
        ts = _node(f"""
          import {{ connect }} from {json.dumps(TS_INDEX)};
          const bb = await connect({{ home: {json.dumps(str(engine.home))}, asAgent: true }});
          console.log(JSON.stringify(await bb.agent("my-bot").check("bash", {{ command: "echo hello" }})));""", tmp_path)
    for decision, reason, message in ((verdict.decision, verdict.reason, verdict.message), (ts["decision"], ts["reason"], ts["message"])):
        assert (decision, reason) == ("block", "agent_not_trusted")
        assert all(words in message for words in expected) and "on purpose" not in message, message
