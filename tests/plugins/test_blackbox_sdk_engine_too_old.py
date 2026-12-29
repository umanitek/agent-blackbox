"""An engine older than v1 is named too old by both clients, never a bare refusal (the 1.10 release draft's finding).

A released 1.9 engine writes no engine record and listens on the default port (9700), so ``connect()`` with no home
asks it. Its gate refuses every /api/v1 path before any router, with an un-enveloped 403. The stand-in below
answers exactly what the released 1.9.2 dashboard was measured to answer in-process (``GET /api/v1/health`` →
403 ``{"error": "missing or invalid session token"}``).

Contracts, for the Python and the TypeScript client alike:

* that refusal is :class:`EngineTooOld`, naming the minimum the SDK needs, whether the program asks as the owner or
  as an agent;
* its help link never points at the program that answered (it is not proven Blackbox: the identity errors' rule);
* a current engine's deliberate 403 (enveloped, e.g. ``not_authorized``) is never read as too old.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

SDK = Path(__file__).resolve().parents[2] / "plugins" / "blackbox" / "sdk"
if str(SDK / "python") not in sys.path:
    sys.path.insert(0, str(SDK / "python"))

import blackbox
from blackbox import errors

TS_CLIENT = (SDK / "typescript" / "dist" / "index.js").as_uri()
OLD_GATE = (403, {"error": "missing or invalid session token"})
CURRENT_REFUSAL = (403, {"error": {"code": "not_authorized", "message": "not for you", "retryable": False}})


class _Engine:
    """A loopback program that answers every request with one (status, body)."""

    def __init__(self, answer):
        status, body = answer

        class Handler(BaseHTTPRequestHandler):
            def _answer(self):
                self.rfile.read(int(self.headers.get("content-length") or 0))
                payload = json.dumps(body).encode()
                self.send_response(status)
                self.send_header("content-type", "application/json")
                self.send_header("content-length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            do_GET = do_POST = _answer

            def log_message(self, *_args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def engine(request):
    running = _Engine(request.param)
    yield running
    running.close()


@pytest.mark.parametrize("engine", [OLD_GATE], indirect=True)
@pytest.mark.parametrize("as_agent", [False, True])
def test_the_python_client_names_a_released_1_9_engine_too_old(engine, as_agent):
    with pytest.raises(errors.EngineTooOld) as raised:
        blackbox.connect(port=engine.port, as_agent=as_agent, environ={})
    assert blackbox.MIN_ENGINE_VERSION in str(raised.value)
    assert f":{engine.port}" not in raised.value.doc_url, "the help link points at the program that answered"


@pytest.mark.parametrize("engine", [CURRENT_REFUSAL], indirect=True)
def test_the_python_client_keeps_a_current_engines_refusal_as_it_is(engine):
    with pytest.raises(errors.BlackboxError) as raised:
        blackbox.connect(port=engine.port, environ={})
    assert not isinstance(raised.value, errors.EngineTooOld) and raised.value.code == "not_authorized"


def _typescript(port: int, as_agent: bool) -> dict:
    script = f"""
      const {{ connect, EngineTooOld, MIN_ENGINE_VERSION }} = await import({json.dumps(TS_CLIENT)});
      try {{
        await connect({{ port: {port}, asAgent: {json.dumps(as_agent)}, env: {{}} }});
        console.log(JSON.stringify({{ connected: true }}));
      }} catch (error) {{
        console.log(JSON.stringify({{ tooOld: error instanceof EngineTooOld, code: error.code ?? "",
                                      message: String(error.message), docUrl: error.docUrl ?? "",
                                      minimum: MIN_ENGINE_VERSION }}));
      }}
    """
    done = subprocess.run(["node", "--input-type=module", "-e", script], capture_output=True, text=True, timeout=60,
                          check=False)
    assert done.returncode == 0, done.stderr
    return json.loads(done.stdout.strip().splitlines()[-1])


@pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
@pytest.mark.parametrize("engine", [OLD_GATE], indirect=True)
@pytest.mark.parametrize("as_agent", [False, True])
def test_the_typescript_client_names_a_released_1_9_engine_too_old(engine, as_agent):
    seen = _typescript(engine.port, as_agent)
    assert seen.get("tooOld") is True, seen
    assert seen["minimum"] in seen["message"] and f":{engine.port}" not in seen["docUrl"], seen


@pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
@pytest.mark.parametrize("engine", [CURRENT_REFUSAL], indirect=True)
def test_the_typescript_client_keeps_a_current_engines_refusal_as_it_is(engine):
    seen = _typescript(engine.port, False)
    assert seen.get("tooOld") is False and seen["code"] == "not_authorized", seen
