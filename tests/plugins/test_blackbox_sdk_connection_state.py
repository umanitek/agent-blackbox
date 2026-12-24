"""What a client says about its engine across a lost connection and the engine's start window, in both clients.

The review of the connect changes: an owner client that connected normally read ``scope == "agent"`` once its
connection dropped (the drop cleared the key, and only the connect-while-down path remembered a key waits), and
``health()`` raised while the engine was starting instead of saying so. Blackbox's own commands then said "not
running" for an engine that was only starting.

Contracts, for the Python and the TypeScript client alike, against the test engine:
* an owner client stays ``scope == "owner"`` after its connection drops, as before it, so a caller never takes an
  owner for an agent because the engine restarted;
* ``health()`` while the engine is in its start window answers ``state == "starting"``, never raises;
* ``blackbox status`` and ``blackbox approve`` say an engine that is starting is starting, not that it is not running;
* ``connect()`` records why it is not connected (``why_not_running`` / ``whyNotRunning``: "" while connected, else
  "starting", "not running", "timed out" or "connection lost"), and status and approve read that reason, never a second
  request: an engine that timed out once makes them say it is not running and return, never a traceback after a second
  full timeout.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest
from _node_check import node

SDK = Path(__file__).resolve().parents[2] / "plugins" / "blackbox" / "sdk"
if str(SDK / "python") not in sys.path:
    sys.path.insert(0, str(SDK / "python"))

import blackbox
from blackbox import errors
from blackbox.testing import FakeEngine

TS_TESTING = (SDK / "typescript" / "dist" / "testing.js").as_uri()
TS_ERRORS = (SDK / "typescript" / "dist" / "errors.js").as_uri()
#: How many health reads the start window answers "starting": the connect, then the client's own health().
STARTING_READS = 3


def _node(script: str) -> dict:
    done = subprocess.run([node(), "--input-type=module", "-e", script], capture_output=True, text=True, timeout=90,
                          check=False)
    assert done.returncode == 0, done.stderr
    return json.loads(done.stdout.strip().splitlines()[-1])


def test_the_python_owner_client_stays_the_owner_after_its_connection_drops():
    with FakeEngine() as engine:
        bb = blackbox.connect(home=engine.home, read_retries=0)
        assert bb.running and bb.scope == "owner"
        engine.stop()
        with pytest.raises(errors.EngineNotRunning):
            bb.findings.recent()
        assert bb.running is False and bb.scope == "owner"


def test_the_typescript_owner_client_stays_the_owner_after_its_connection_drops():
    seen = _node(f"""
      const {{ FakeEngine }} = await import({json.dumps(TS_TESTING)});
      const {{ EngineNotRunning }} = await import({json.dumps(TS_ERRORS)});
      const engine = await FakeEngine.start();
      const bb = await engine.connect({{ readRetries: 0 }});
      const before = bb.scope;
      await engine.stop();
      let lost = false;
      try {{ await bb.findings.recent(); }} catch (error) {{ lost = error instanceof EngineNotRunning; }}
      console.log(JSON.stringify({{ before, lost, running: bb.running, after: bb.scope }}));
      await engine.close();
    """)
    assert seen == {"before": "owner", "lost": True, "running": False, "after": "owner"}, seen


def test_the_python_clients_health_says_the_engine_is_starting():
    with FakeEngine() as engine:
        engine.fail_next("health.get", times=STARTING_READS, status=503, retry_after=1, code="engine_starting")
        bb = blackbox.connect(home=engine.home)
        assert bb.running is False
        assert bb.health().state == "starting"


def test_the_typescript_clients_health_says_the_engine_is_starting():
    seen = _node(f"""
      const {{ FakeEngine }} = await import({json.dumps(TS_TESTING)});
      const engine = await FakeEngine.start();
      try {{
        engine.failNext("health.get", {STARTING_READS}, 503, 1, "engine_starting");
        const bb = await engine.connect();
        console.log(JSON.stringify({{ running: bb.running, state: (await bb.health()).state }}));
      }} finally {{ await engine.close(); }}
    """)
    assert seen == {"running": False, "state": "starting"}, seen


class _NotConnected:
    """A client connect() gave without a connection, for *why*; asking it anything more raises, as a second request to
    an engine that timed out would (after its own full timeout)."""

    running, scope = False, "owner"

    def __init__(self, why: str) -> None:
        self.why_not_running = why

    def health(self):
        raise errors.EngineTimeout("a second request: the engine did not answer in time")


class _Tty:
    def __init__(self) -> None:
        self.text = ""

    def write(self, text: str) -> int:
        self.text += text
        return len(text)

    def flush(self) -> None:
        pass


def _status_and_approve(monkeypatch, capsys, client) -> tuple[str, str]:
    from _blackbox_loader import load_blackbox
    cli = load_blackbox("cli")
    command = load_blackbox("approvals.approve_command")
    sdk = load_blackbox("kernel.bundled_sdk").client()
    monkeypatch.setattr(sdk, "connect", lambda **_: client)
    assert cli._print_engine() is None
    tty = _Tty()
    assert command._owner_client(tty) is None
    return capsys.readouterr().out, tty.text


def test_status_and_approve_say_a_starting_engine_is_starting(monkeypatch, capsys):
    status, approve = _status_and_approve(monkeypatch, capsys, _NotConnected("starting"))
    assert "starting" in status and "not running" not in status
    assert "starting" in approve and "not running" not in approve


@pytest.mark.parametrize("why", ["timed out", "connection lost", "not running"])
def test_status_and_approve_read_why_without_a_second_request(monkeypatch, capsys, why):
    status, approve = _status_and_approve(monkeypatch, capsys, _NotConnected(why))
    assert "not running" in status and "Blackbox is not running" in approve


def test_the_python_client_records_why_it_is_not_connected():
    with FakeEngine() as engine:
        live = blackbox.connect(home=engine.home, read_retries=0)   # connected before the start window below
        assert live.why_not_running == ""
        engine.fail_next("health.get", times=STARTING_READS, status=503, retry_after=1, code="engine_starting")
        assert blackbox.connect(home=engine.home).why_not_running == "starting"
        engine.stop()
        assert blackbox.connect(home=engine.home).why_not_running == "not running"
        with pytest.raises(errors.EngineNotRunning):
            live.findings.recent()
        assert live.why_not_running == "connection lost"


def test_the_typescript_client_records_why_it_is_not_connected():
    seen = _node(f"""
      const {{ FakeEngine }} = await import({json.dumps(TS_TESTING)});
      const engine = await FakeEngine.start();
      const live = await engine.connect({{ readRetries: 0 }});   // connected before the start window below
      const up = live.whyNotRunning;
      engine.failNext("health.get", {STARTING_READS}, 503, 1, "engine_starting");
      const starting = (await engine.connect()).whyNotRunning;
      await engine.stop();
      const down = (await engine.connect()).whyNotRunning;
      try {{ await live.findings.recent(); }} catch {{}}
      console.log(JSON.stringify({{ up, starting, down, lost: live.whyNotRunning }}));
      await engine.close();
    """)
    assert seen == {"up": "", "starting": "starting", "down": "not running", "lost": "connection lost"}, seen


def test_the_python_clients_reason_follows_a_later_call_that_can_not_connect():
    """The reason is never stale (the code review): connected while the engine was starting, then the engine is gone
    when the next call tries: the reason is what that call met."""
    with FakeEngine() as engine:
        engine.fail_next("health.get", times=STARTING_READS, status=503, retry_after=1, code="engine_starting")
        bb = blackbox.connect(home=engine.home, read_retries=0)
        assert bb.why_not_running == "starting"
        engine.stop()
        with pytest.raises(errors.EngineNotRunning):
            bb.findings.recent()
        assert bb.why_not_running == "not running"


def test_the_typescript_clients_reason_follows_a_later_call_that_can_not_connect():
    seen = _node(f"""
      const {{ FakeEngine }} = await import({json.dumps(TS_TESTING)});
      const engine = await FakeEngine.start();
      engine.failNext("health.get", {STARTING_READS}, 503, 1, "engine_starting");
      const bb = await engine.connect({{ readRetries: 0 }});
      const first = bb.whyNotRunning;
      await engine.stop();
      try {{ await bb.findings.recent(); }} catch {{}}
      console.log(JSON.stringify({{ first, then: bb.whyNotRunning }}));
      await engine.close();
    """)
    assert seen == {"first": "starting", "then": "not running"}, seen


def test_the_reasons_map_is_read_only():
    with pytest.raises(TypeError):
        errors.NOT_CONNECTED_WHY[errors.EngineNotRunning] = "something else"


@pytest.mark.parametrize("failure", [errors.EngineTimeout, errors.EngineConnectionLost])
def test_the_python_clients_health_says_off_when_the_engine_does_not_answer_whole(monkeypatch, failure):
    """health()'s doc says "off" when no engine answers: a read that timed out or whose connection ended without an
    answer is that too, never an error (the code review)."""
    with FakeEngine() as engine:
        bb = blackbox.connect(home=engine.home)
        monkeypatch.setattr(bb, "_send_once", lambda *_args, **_kw: (_ for _ in ()).throw(failure("no answer")))
        assert bb.health().state == "off"


def test_the_typescript_clients_health_says_off_when_the_engine_does_not_answer_whole():
    seen = _node(f"""
      const {{ FakeEngine }} = await import({json.dumps(TS_TESTING)});
      const {{ EngineTimeout, EngineConnectionLost }} = await import({json.dumps(TS_ERRORS)});
      const engine = await FakeEngine.start();
      const states = [];
      for (const Failure of [EngineTimeout, EngineConnectionLost]) {{
        const bb = await engine.connect();
        bb.sendOnce = async () => {{ throw new Failure("no answer"); }};
        states.push((await bb.health()).state);
      }}
      console.log(JSON.stringify(states));
      await engine.close();
    """)
    assert seen == ["off", "off"], seen


class _Quiet:
    """A listener that takes each connection and either holds it unanswered (``cut=False``: a hung engine) or closes it
    at once (``cut=True``: one that died mid-request)."""

    def __init__(self, cut: bool) -> None:
        import socket
        import threading
        self.cut, self.held = cut, []
        self.socket = socket.socket()
        self.socket.bind(("127.0.0.1", 0))
        self.socket.listen(8)
        self.port = self.socket.getsockname()[1]
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self) -> None:
        while True:
            try:
                taken = self.socket.accept()[0]
            except OSError:
                return
            taken.close() if self.cut else self.held.append(taken)

    def close(self) -> None:
        self.socket.close()
        for taken in self.held:
            taken.close()


@pytest.mark.parametrize("cut, reason", [(False, "engine_timeout"), (True, "engine_connection_lost")],
                         ids=["went-quiet", "cut"])
def test_the_typescript_clients_check_blocks_when_the_engine_was_reached_and_gave_nothing(tmp_path, cut, reason):
    """As the Python client (test_blackbox_sdk_client): a listener reached at the connect that goes quiet or cuts the
    line is a block, never on_unavailable's allow; only nothing listening or a starting engine is."""
    quiet = _Quiet(cut)
    try:
        (tmp_path / "engine.json").write_text(json.dumps({"api": "v1", "engine_version": "1.10.0", "port": quiet.port,
                                                          "pid": 1, "started_at": 1, "instance_id": "i-1"}),
                                              encoding="utf-8")
        index = json.dumps((SDK / "typescript" / "dist" / "index.js").as_uri())
        seen = _node(f"""
          const {{ connect }} = await import({index});
          const bb = await connect({{ home: {json.dumps(str(tmp_path))}, asAgent: true, timeoutMs: 300, readRetries: 0 }});
          const verdict = await bb.check("bash");
          console.log(JSON.stringify([verdict.decision, verdict.checked, verdict.reason]));
        """)
    finally:
        quiet.close()
    assert seen == ["block", False, reason], seen
