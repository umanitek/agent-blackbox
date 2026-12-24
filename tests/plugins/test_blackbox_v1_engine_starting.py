"""An engine that is still starting says so: ``engine_starting``, never ``engine_unavailable`` (engine SDK; the
companion app showed "engine down" for an engine that was only starting).

Contracts:
- while the saved settings are still being read, a v1 read of them answers 503 ``engine_starting`` with a
  ``Retry-After``, retryable — never a guessed mode, and never the code of a broken engine;
- while the server has not taken its port yet (the post-bind publish has not run), a health check that asks for a
  signed proof answers 503 ``engine_starting`` with a ``Retry-After`` — never a proof for no port, which a client
  reads as an engine that can not prove itself; a health check with no nonce still answers;
- ``engine_starting`` means only "not finished starting, and nothing is wrong" (review of the first cut): a REAL
  config.yaml that can not be parsed or read (mode 000) answers 503 ``engine_unavailable`` naming the problem in
  plain words (never the file's content), so the person fixes it instead of waiting forever; and a proof asked
  for after the start window (``handlers.START_WINDOW_SECONDS``) with the port still not taken answers
  ``engine_unavailable`` naming that the engine never published its port — measured on an injected clock;
- a real failure (the engine could not judge a call) stays ``engine_unavailable``;
- the code is in the contract's list and its help page, and both clients raise ``EngineStarting``, an
  ``EngineUnavailable``, retryable, with the engine's wait.
Red on the branch before the code existed.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest
from _blackbox_loader import load_blackbox
from _v1_app import BOUND_PORT, as_plain_program, build_v1

REPO = Path(__file__).resolve().parents[2]
TS_DIST = REPO / "plugins" / "blackbox" / "sdk" / "typescript" / "dist"


@pytest.fixture()
def v1(tmp_path, monkeypatch):
    return build_v1(tmp_path, monkeypatch)


def _owner(v1):
    as_plain_program(v1)
    return {"X-Blackbox-Token": v1.bearer}


def _starting(answer) -> dict:
    assert answer.status_code == 503, answer.text
    error = answer.json()["error"]
    assert error["code"] == "engine_starting" and error["retryable"] is True
    assert int(answer.headers["Retry-After"]) >= 1
    return error


def test_settings_still_being_read_answer_engine_starting(v1, monkeypatch):
    monkeypatch.setattr(load_blackbox("kernel.settings"), "read_settings", lambda: {"mode": "starting", "starting": True})
    _starting(v1.client.get("/api/v1/settings", headers=_owner(v1)))


def test_a_mode_that_can_not_be_read_once_started_is_not_starting(v1, monkeypatch):
    monkeypatch.setattr(load_blackbox("kernel.settings"), "read_settings", lambda: {"mode": "???", "starting": False})
    answer = v1.client.get("/api/v1/settings", headers=_owner(v1))
    assert answer.status_code == 503 and answer.json()["error"]["code"] == "engine_unavailable"


def _real_config(v1, tmp_path, monkeypatch, text: str, *, mode: int = 0o600) -> None:
    """A REAL config.yaml in a fresh HERMES_HOME, and no read of the saved settings yet in this process."""
    home = tmp_path / "hermes"
    home.mkdir()
    config = home / "config.yaml"
    config.write_text(text, encoding="utf-8")
    config.chmod(mode)
    monkeypatch.setenv("HERMES_HOME", str(home))
    load_blackbox("kernel.config_values.saved_entry").forget()


def _unavailable_naming(answer, problem: str) -> str:
    assert answer.status_code == 503, answer.text
    error = answer.json()["error"]
    assert error["code"] == "engine_unavailable" and "Retry-After" not in answer.headers
    assert problem in error["message"]
    return error["message"]


def test_a_config_that_can_not_be_parsed_is_unavailable_and_says_so(v1, tmp_path, monkeypatch):
    _real_config(v1, tmp_path, monkeypatch, "plugins: [entries\n  blackbox: {mode: block, secret-ish: s3cr3t-value\n")
    message = _unavailable_naming(v1.client.get("/api/v1/settings", headers=_owner(v1)), "could not be parsed")
    assert "s3cr3t" not in message and "entries" not in message   # never the file's content
    refused = v1.client.post("/api/v1/settings", headers=_owner(v1), json={"mode": "block"})   # a save stays strict
    assert refused.status_code in (400, 503) and refused.json()["error"]["code"] != "engine_starting", refused.text
    assert "s3cr3t" not in refused.text


@pytest.mark.skipif(os.geteuid() == 0, reason="root reads a mode-000 file")
def test_a_config_that_can_not_be_read_is_unavailable_and_says_so(v1, tmp_path, monkeypatch):
    _real_config(v1, tmp_path, monkeypatch, "plugins:\n  entries:\n    blackbox:\n      mode: block\n", mode=0o000)
    try:
        _unavailable_naming(v1.client.get("/api/v1/settings", headers=_owner(v1)), "permission denied")
    finally:
        (tmp_path / "hermes" / "config.yaml").chmod(0o600)


def test_a_fresh_start_with_a_good_config_answers_its_mode(v1, tmp_path, monkeypatch):
    _real_config(v1, tmp_path, monkeypatch, "plugins:\n  entries:\n    blackbox:\n      mode: block\n")
    answer = v1.client.get("/api/v1/settings", headers=_owner(v1))
    assert answer.status_code == 200 and answer.json()["mode"] == "block"


def test_a_proof_before_the_port_is_taken_answers_engine_starting(v1):
    _starting(v1.client.get("/api/v1/health", params={"nonce": "n" * 32}))
    assert v1.client.get("/api/v1/health").status_code == 200   # no proof asked: the engine answers
    v1.routes.publish(v1.app, BOUND_PORT)
    signed = v1.client.get("/api/v1/health", params={"nonce": "n" * 32})
    assert signed.status_code == 200 and signed.json()["proof"]


def test_a_port_never_published_in_the_start_window_is_unavailable(v1, monkeypatch):
    handlers = v1.routes.handlers
    started = v1.app.state.engine_started
    monkeypatch.setattr(handlers, "monotonic", lambda: started + handlers.START_WINDOW_SECONDS)
    _starting(v1.client.get("/api/v1/health", params={"nonce": "n" * 32}))   # the window's last moment: starting
    monkeypatch.setattr(handlers, "monotonic", lambda: started + handlers.START_WINDOW_SECONDS + 1)
    _unavailable_naming(v1.client.get("/api/v1/health", params={"nonce": "n" * 32}), "never published its port")
    assert v1.client.get("/api/v1/health").status_code == 200   # no proof asked: it still answers


def test_a_real_failure_stays_engine_unavailable(v1, monkeypatch):
    def broken(*_args, **_kwargs):
        raise RuntimeError("the guard is broken")
    monkeypatch.setattr(load_blackbox("guard"), "tool_call_verdict", broken)
    answer = v1.client.post("/api/v1/check", headers=_owner(v1), json={"tool": "terminal", "args": {"command": "ls"}})
    assert answer.status_code == 503 and answer.json()["error"]["code"] == "engine_unavailable"


def test_the_code_is_in_the_contract_with_its_help_page(v1):
    errors = load_blackbox("engine.errors")
    assert "engine_starting" in errors.CODES and "engine_starting" in errors.RETRYABLE
    page = v1.client.get("/docs/errors/engine_starting")
    assert page.status_code == 200 and "starting" in page.text


_ANSWER = {"error": {"code": "engine_starting", "message": "the settings are still being read", "retryable": True,
                     "doc_url": "", "request_id": "r-1", "details": {}, "param": ""}}


def test_the_python_client_raises_engine_starting():
    from blackbox import errors
    error = errors.from_answer(503, _ANSWER, base_url="http://127.0.0.1:9700", retry_after=2.0)
    assert type(error) is errors.EngineStarting and isinstance(error, errors.EngineUnavailable)
    assert error.code == "engine_starting" and errors.retryable(error) and error.retry_after == 2.0


@pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
def test_the_typescript_client_raises_engine_starting():
    script = f"""
      const errors = await import({json.dumps((TS_DIST / 'errors.js').as_uri())});
      const error = errors.fromAnswer(503, {json.dumps(_ANSWER)}, "http://127.0.0.1:9700", "", 2);
      console.log(JSON.stringify({{ starting: error instanceof errors.EngineStarting,
        unavailable: error instanceof errors.EngineUnavailable, code: error.code, retryable: error.retryable,
        wait: error.retryAfter }}));"""
    shown = json.loads(subprocess.run([shutil.which("node"), "--input-type=module", "-e", script], capture_output=True,
                                      text=True, timeout=60, check=True).stdout)
    assert shown == {"starting": True, "unavailable": True, "code": "engine_starting", "retryable": True, "wait": 2}
