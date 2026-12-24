"""Both clients' ``approvals.pair`` decode the REAL engine's three answers (the reviewer's Low on the pairing routes).

The answers are not written by hand: each test first asks the real v1 app (``_v1_app.build_v1``) to pair a key
three ways and keeps exactly what it answered:

* 200: a new key proved with the key in force (a ``Pairing``, ``paired`` true);
* 428: a first key, held for the person (``{"approval": ...}``);
* 403: a proof that does not fit (the error envelope, ``not_authorized``).

Those bodies are then given to each client's own ``pair`` through a connection that answers as the client's
transport does (a 428 is returned, any other failure raised through the SDK's own ``from_answer`` /
``fromAnswer``). Contracts, for the Python and the TypeScript client alike:

* the 200 is an applied ``Change`` whose value is the ``Pairing``;
* the 428 is a held ``Change`` whose ``approval`` is the held pairing (its id, waiting);
* the 403 raises ``NotAuthorized`` (``not_authorized``, naming ``key``), never an applied change;
* what each sends is ``{"key", "proof"}`` to ``POST /api/v1/pairing``.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import types
from pathlib import Path

import pytest
from _blackbox_loader import load_blackbox
from _v1_app import build_v1

REPO = Path(__file__).resolve().parents[2]
SDK = REPO / "plugins" / "blackbox" / "sdk"
if str(SDK / "python") not in sys.path:
    sys.path.insert(0, str(SDK / "python"))

from blackbox import errors
from blackbox._namespaces.approvals import Approvals
from blackbox.transport import Answer

KEY, NEW = bytes([5] * 32), bytes([7] * 32)
APP = "/Applications/Companion.app/Contents/MacOS/Companion"
STARTED = 1_700_000_000.5
BASE_URL = "http://127.0.0.1:1"
TS_DIST = SDK / "typescript" / "dist"


@pytest.fixture()
def answers(tmp_path, monkeypatch) -> dict[str, tuple[int, object]]:
    """The real v1 app's answers to one pairing each way: {"paired" | "held" | "refused": (status, body)}."""
    v1 = build_v1(tmp_path, monkeypatch)
    approvals = load_blackbox("approvals")
    monkeypatch.setattr(load_blackbox("agent_hooks"), "process_started", lambda pid: STARTED)

    class NothingPinned(approvals.CompanionPin):
        def caller(self, program, pid=0, started=None, started_of=None):
            return approvals.Caller(program or "", False)

    store = approvals.Approvals(companion=NothingPinned())
    monkeypatch.setattr(approvals, "STORE", store)
    v1.caller["asker"] = v1.asker(pid=4243, program=APP, signer="", agent="", read=True, started=STARTED)
    headers = {"X-Blackbox-Token": v1.bearer}

    def asked(body: dict) -> tuple[int, object]:
        answer = v1.client.post("/api/v1/pairing", headers=headers, json=body)
        return answer.status_code, answer.json()

    held = asked({"key": KEY.hex()})
    store._key = KEY   # paired (tests may reach the store's internals)
    proof = approvals.sign(KEY, approvals.pair_message(NEW.hex()))
    refused = asked({"key": NEW.hex(), "proof": approvals.sign(NEW, approvals.pair_message(NEW.hex()))})
    paired = asked({"key": NEW.hex(), "proof": proof})
    found = {"paired": paired, "held": held, "refused": refused}
    assert [status for status, _ in found.values()] == [200, 428, 403]
    return {**found, "proof": (0, proof)}


class _Connection:
    """Answers one request with (*status*, *body*) as the Python client's ``request`` does: 2xx and 428 returned,
    every other status raised as its typed error."""

    def __init__(self, status: int, body: object):
        self.status, self.body, self.sent = status, body, []
        self.options = types.SimpleNamespace(timeout=5.0)

    def request(self, method, path, query=None, body=None, timeout=None, **_options):
        self.sent.append((method, path, body))
        if self.status >= 400 and self.status != 428:
            raise errors.from_answer(self.status, self.body, base_url=BASE_URL)
        return Answer(status=self.status, body=self.body)


def test_the_python_client_decodes_the_engines_paired_held_and_refused_answers(answers):
    proof = answers["proof"][1]
    connection = _Connection(*answers["paired"])
    change = Approvals(connection).pair(NEW.hex(), proof=proof)
    assert change.applied and change.value.paired is True and change.approval is None
    assert connection.sent == [("POST", "/api/v1/pairing", {"key": NEW.hex(), "proof": proof})]

    status, body = answers["held"]
    held = Approvals(_Connection(status, body)).pair(KEY.hex())
    assert not held.applied and held.value is None
    assert held.approval.id == body["approval"]["id"] and held.approval.state == "waiting"

    with pytest.raises(errors.NotAuthorized) as refused:
        Approvals(_Connection(*answers["refused"])).pair(NEW.hex(), proof="0" * 64)
    assert refused.value.code == "not_authorized" and refused.value.param == "key"


@pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
def test_the_typescript_client_decodes_the_engines_paired_held_and_refused_answers(answers):
    script = f"""
      const {{ Approvals }} = await import({json.dumps((TS_DIST / "namespaces.js").as_uri())});
      const {{ fromAnswer, NotAuthorized }} = await import({json.dumps((TS_DIST / "errors.js").as_uri())});
      const answers = {json.dumps(answers)};
      const connection = (status, body, sent) => ({{
        options: {{ timeoutMs: 5000 }},
        request: async (method, path, options = {{}}) => {{
          sent.push([method, path, options.body ?? null]);
          if (status >= 400 && status !== 428) throw fromAnswer(status, body, {json.dumps(BASE_URL)});
          return {{ status, body, replayed: false }};
        }},
      }});
      const out = {{}};
      const sent = [];
      const paired = await new Approvals(connection(...answers.paired, sent)).pair({json.dumps(NEW.hex())},
                                                                                  {{ proof: answers.proof[1] }});
      out.paired = {{ applied: paired.applied, value: paired.value, approval: paired.approval, sent }};
      const held = await new Approvals(connection(...answers.held, [])).pair({json.dumps(KEY.hex())});
      out.held = {{ applied: held.applied, value: held.value, id: held.approval?.id, state: held.approval?.state }};
      try {{
        await new Approvals(connection(...answers.refused, [])).pair({json.dumps(NEW.hex())}, {{ proof: "0".repeat(64) }});
        out.refused = {{ raised: false }};
      }} catch (error) {{
        out.refused = {{ raised: true, notAuthorized: error instanceof NotAuthorized, code: error.code, param: error.param }};
      }}
      console.log(JSON.stringify(out));
    """
    done = subprocess.run(["node", "--input-type=module", "-e", script], capture_output=True, text=True, timeout=60,
                          check=False)
    assert done.returncode == 0, done.stderr
    seen = json.loads(done.stdout.strip().splitlines()[-1])
    proof = answers["proof"][1]
    assert seen["paired"]["applied"] is True and seen["paired"]["value"]["paired"] is True
    assert seen["paired"]["approval"] is None
    assert seen["paired"]["sent"] == [["POST", "/api/v1/pairing", {"key": NEW.hex(), "proof": proof}]]
    assert seen["held"] == {"applied": False, "value": None, "id": answers["held"][1]["approval"]["id"], "state": "waiting"}
    assert seen["refused"] == {"raised": True, "notAuthorized": True, "code": "not_authorized", "param": "key"}
