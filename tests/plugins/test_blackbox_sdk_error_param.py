"""An ``invalid_request`` names the field it refused (the industry benchmark's gap: messages were prose only), as
Stripe's ``param``. Contracts:

* the strict body reader names the field: a top-level one ("mode"), an unknown one, a nested record's
  ("notifications.bogus"), a list item's ("rules[0].nope"); a body that is not an object names none;
* the v1 envelope carries it as ``param``, on the real app;
* both clients read it onto the error they raise (``error.param``), "" when the engine named none.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
from _blackbox_loader import load_blackbox
from _v1_app import as_plain_program, build_v1

SDK = Path(__file__).resolve().parents[2] / "plugins" / "blackbox" / "sdk"
if str(SDK / "python") not in sys.path:
    sys.path.insert(0, str(SDK / "python"))

from blackbox import errors


def _refused(model: str, body: object) -> str:
    models = load_blackbox("engine.models")
    with pytest.raises(models.BadRecord) as bad:
        models.read_record(getattr(models, model), body)
    return bad.value.param


def test_the_body_reader_names_the_field_it_refused():
    assert _refused("SettingsChange", {"mode": 7}) == "mode"
    assert _refused("SettingsChange", {"nope": 1}) == "nope"
    assert _refused("SettingsChange", {"notifications": {"bogus": 1}}) == "notifications.bogus"
    assert _refused("PermissionCatalogue", {"rules": [{"nope": 1}]}) == "rules[0].nope"
    assert _refused("SettingsChange", ["not", "an", "object"]) == ""


@pytest.fixture()
def v1(tmp_path, monkeypatch):
    return build_v1(tmp_path, monkeypatch)


def test_the_v1_envelope_names_the_field(v1):
    as_plain_program(v1)
    headers = {"X-Blackbox-Token": v1.bearer}
    bad = v1.client.post("/api/v1/settings", headers=headers, json={"notifications": {"bogus": 1}})
    assert bad.status_code == 400
    assert bad.json()["error"]["code"] == "invalid_request" and bad.json()["error"]["param"] == "notifications.bogus"
    wrong = v1.client.get("/api/v1/findings?limit=many", headers=headers).json()["error"]
    assert (wrong["code"], wrong["param"]) == ("invalid_request", "limit")


def test_both_clients_read_the_field_onto_the_error():
    envelope = {"error": {"code": "invalid_request", "message": "no", "param": "scope.folder"}}
    raised = errors.from_answer(400, envelope, base_url="http://127.0.0.1:9700")
    assert isinstance(raised, errors.InvalidRequest) and raised.param == "scope.folder"
    assert errors.from_answer(400, {"error": {"code": "invalid_request"}}, base_url="http://h").param == ""
    node = shutil.which("node")
    if node is None:
        pytest.skip("node not installed")
    built = (SDK / "typescript" / "dist" / "errors.js").as_uri()
    script = (f"import {{ fromAnswer }} from {json.dumps(built)};"
              f"const e = fromAnswer(400, {json.dumps(envelope)}, 'http://127.0.0.1:9700');"
              "console.log(JSON.stringify({name: e.name, param: e.param}));")
    told = json.loads(subprocess.run([node, "--input-type=module", "-e", script], capture_output=True, text=True,
                                     timeout=60, check=True).stdout)
    assert told == {"name": "InvalidRequest", "param": "scope.folder"}


def test_every_refusal_of_one_field_names_it(v1):
    """The reviewer's nit and Low: a read missing its required parameter is 400 naming it (never a 404), and every
    other refusal of one field names that field."""
    from _v1_app import as_agent
    headers = {"X-Blackbox-Token": v1.bearer}
    as_plain_program(v1)

    def refused(answer):
        assert answer.status_code == 400, answer.text[:200]
        return answer.json()["error"]["param"]

    assert refused(v1.client.get("/api/v1/agents/instances/claude-code:aaaaaaaaaaaaaaaa/prompts", headers=headers)) == "entry"
    assert refused(v1.client.get("/api/v1/shields/trader/event", headers=headers)) == "event"
    assert refused(v1.client.get("/api/v1/agents/processes/not-a-pid", headers=headers)) == "id"
    assert refused(v1.client.post("/api/v1/check", headers=headers, json={"args": {}})) == "tool"
    assert refused(v1.client.post("/api/v1/check", headers=headers,
                                  json={"tool": "bash", "args": {}, "agent": "custom:Not A Name"})) == "agent"
    as_agent(v1)
    assert refused(v1.client.post("/api/v1/asks", json={"capability": "no-such-thing"})) == "capability"


#: The released 1.9.1 / 1.9.2 gate's answer to every /api/v1 path (BB-118: captured from their own apps): a bare 403,
#: no v1 envelope. A current engine's refusal always carries the envelope.
OLD_GATE = {"error": "missing or invalid session token"}
REFUSAL = {"error": {"code": "agent_not_trusted", "message": "bound to another program"}}


def test_both_clients_say_whether_an_error_answer_carried_the_v1_envelope():
    """Review of BB-118's fix: a caller that falls back for an engine older than v1 must tell its bare 403 from a
    current engine's deliberate refusal (both are classed scope-refused), so the error says which it was."""
    assert errors.from_answer(403, OLD_GATE, base_url="http://h").enveloped is False
    assert errors.from_answer(403, REFUSAL, base_url="http://h").enveloped is True
    assert errors.EngineNotRunning("down").enveloped is False   # no engine answered at all
    node = shutil.which("node")
    if node is None:
        pytest.skip("node not installed")
    built = (SDK / "typescript" / "dist" / "errors.js").as_uri()
    script = (f"import {{ fromAnswer, EngineNotRunning }} from {json.dumps(built)};"
              f"console.log(JSON.stringify([fromAnswer(403, {json.dumps(OLD_GATE)}, 'http://h').enveloped,"
              f" fromAnswer(403, {json.dumps(REFUSAL)}, 'http://h').enveloped, new EngineNotRunning('down').enveloped]));")
    told = json.loads(subprocess.run([node, "--input-type=module", "-e", script], capture_output=True, text=True,
                                     timeout=60, check=True).stdout)
    assert told == [False, True, False]
