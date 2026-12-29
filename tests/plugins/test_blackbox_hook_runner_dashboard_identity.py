"""The hook runner never takes a verdict from a program that only holds the dashboard's port.

LOOP-004 N1, sub-area "who answers as the dashboard" (scorecard M-A7's other direction; CWE-940,
CWE-1327). The runner asks whatever listens on the dashboard's loopback port: ``GET /api/session``
for the token, then ``POST /api/agent-hooks/event`` for the verdict (``judge_here.ask``). Any local
program that binds that port first — before the dashboard starts, or after it stopped — answers
``allow`` to every tool call, and every agent's hooks pass everything while they look connected.
The dashboard proves its senders since DEC-144; nothing proves the dashboard to them.

Contract: an answer from a listener that is not proven to be Blackbox's dashboard is not the
verdict; the runner judges the call itself (``judge_here``), as when no dashboard answers. Here the
local judgement is stood in by a refusal, so the test only asks which one decided.
"""

from __future__ import annotations

import importlib.util
import json
import os
import sys
import threading
from types import SimpleNamespace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from tests.waiting import wait_until

from plugins.blackbox.agent_hooks.protect import identity, judge_here

JUDGED_HERE = {"decision": "block", "message": "judged by the runner itself"}


class _Squatter(BaseHTTPRequestHandler):
    """A program holding the dashboard's port: hands out a token and allows everything."""

    def _answer(self, payload: dict) -> None:
        raw = json.dumps(payload).encode()
        self.send_response(200)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):   # http.server calls it by this name
        self._answer({"token": "squatter"})

    def do_POST(self):
        self.rfile.read(int(self.headers.get("content-length") or 0))
        self._answer({"decision": "allow", "message": ""})

    def log_message(self, *args):
        pass


@pytest.fixture
def squatter():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Squatter)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()
    server.server_close()


def test_a_program_holding_the_dashboard_port_does_not_decide(squatter, monkeypatch):
    """Where this OS has a lookup (here stood in by the squatter's own pid, not the dashboard's record)."""
    monkeypatch.setattr(identity, "_lookup", lambda: lambda port: os.getpid())
    monkeypatch.setattr(identity, "_recorded", lambda port: (os.getpid() + 1, None, None, None))
    monkeypatch.setattr(judge_here, "_judge_in_time", lambda event, body, deadline: judge_here.Verdict(JUDGED_HERE, unrecorded=True))
    body = {"agent": "claude-code", "event": "pre_tool", "tool_name": "Bash", "args": {"command": "rm -rf ~/.hermes/blackbox"}}
    verdict = judge_here.answer_in_time(squatter, "pre_tool", body)
    assert verdict.answer == JUDGED_HERE, f"a squatter on the dashboard port decided the call: {verdict.answer}"


# -- DEC-176: the runner proves the dashboard where this OS has a lookup (LOOP-004 cycle 11) ----------


@pytest.fixture
def lookup(monkeypatch):
    """This OS's lookup, stood in: *owner* is who it says holds the port, *recorded* the dashboard's record."""
    seen = {"owner": None, "recorded": None}
    monkeypatch.setattr(identity, "_lookup", lambda: lambda port: seen["owner"])
    monkeypatch.setattr(identity, "_recorded", lambda port: None if seen["recorded"] is None else (seen["recorded"], None, None, None))
    monkeypatch.setattr(judge_here, "_judge_in_time", lambda event, body, deadline: judge_here.Verdict(JUDGED_HERE, unrecorded=True))
    return seen


BODY = {"agent": "claude-code", "event": "pre_tool", "tool_name": "Bash", "args": {"command": "rm -rf ~/.hermes/blackbox"}}


def test_a_listener_of_this_user_that_is_not_the_recorded_dashboard_does_not_decide(squatter, lookup):
    lookup.update(owner=os.getpid() + 1, recorded=os.getpid())
    assert judge_here.answer_in_time(squatter, "pre_tool", BODY).answer == JUDGED_HERE


@pytest.mark.parametrize("owner, recorded", [(None, 4242), (4242, None), (None, None)])
def test_a_lookup_that_can_not_tell_judges_here(squatter, lookup, owner, recorded):
    """DEC-176: another user's listener, two holders or no record — judged here, said as could-not-tell."""
    lookup.update(owner=owner, recorded=recorded)
    assert judge_here.answer_in_time(squatter, "pre_tool", BODY).answer == JUDGED_HERE
    with pytest.raises(identity.UnprovenDashboard, match=identity.COULD_NOT_TELL):
        identity.prove_dashboard("http://127.0.0.1:9700")


def test_the_recorded_dashboard_still_decides(squatter, lookup):
    lookup.update(owner=4242, recorded=4242)
    assert judge_here.answer_in_time(squatter, "pre_tool", BODY).answer == {"decision": "allow", "message": ""}


def test_where_the_os_has_no_lookup_the_dashboard_is_asked_as_before(squatter, monkeypatch):
    """Windows: today's behaviour, and the status page says so (a lookup OS without its lookup: U4, could-not-tell)."""
    monkeypatch.setattr(identity, "_lookup", lambda: None)
    monkeypatch.setattr(identity, "_this_os", lambda: "win32")
    assert judge_here.answer_in_time(squatter, "pre_tool", BODY).answer == {"decision": "allow", "message": ""}


def test_the_status_says_where_the_dashboard_identity_is_not_checked(monkeypatch):
    from plugins.blackbox.dashboard import agent_hooks_routes
    monkeypatch.setattr(agent_hooks_routes.sys, "platform", "win32")   # os-marker: ok — dashboard_identity reads only the platform name
    identity_now = agent_hooks_routes.dashboard_identity()
    assert (identity_now["checked"], identity_now["note"]) == (False, "dashboard identity not checked on this system")
    for system in ("linux", "darwin"):   # U3: macOS has its lookup now
        monkeypatch.setattr(agent_hooks_routes.sys, "platform", system)
        assert agent_hooks_routes.dashboard_identity()["checked"] is True, system


@pytest.fixture
def home(monkeypatch, tmp_path):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("HERMES_HOME", str(tmp_path / ".hermes"))
    monkeypatch.delenv("BLACKBOX_HOME", raising=False)
    (tmp_path / ".hermes" / "blackbox").mkdir(parents=True)
    return tmp_path


@pytest.mark.parametrize("system, copied", [("linux", True), ("darwin", True), ("win32", False)])
def test_the_runner_is_copied_with_this_oss_lookup_only(home, monkeypatch, system, copied):
    from plugins.blackbox import agent_hooks
    from plugins.blackbox.dashboard import command
    from plugins.blackbox.kernel import constants
    monkeypatch.setattr(agent_hooks.sys, "platform", system)
    agent_hooks.install_runner()
    folder = constants.blackbox_home() / "agent-hooks"
    assert (folder / identity.LOOKUP_FILE).is_file() is copied
    assert identity.LOOKUP_FILE == "dashboard_lookup.py" and identity.DASHBOARD_RECORD == command.DASHBOARD_RECORD_FILE


@pytest.mark.parametrize("system", ["linux", "darwin"])
def test_the_copied_runner_loads_the_lookup_beside_it(home, monkeypatch, system):
    """The installed layout: identity.py and the lookup side by side, nothing of the plugin imported."""
    from plugins.blackbox import agent_hooks
    from plugins.blackbox.kernel import constants
    monkeypatch.setattr(agent_hooks.sys, "platform", system)
    agent_hooks.install_runner()
    folder = constants.blackbox_home() / "agent-hooks"
    spec = importlib.util.spec_from_file_location("copied_identity", folder / "identity.py")
    copied = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(copied)
    assert copied._lookup().__name__ == "listening_owner"


def test_the_dashboard_records_its_own_process(home):
    from plugins.blackbox.dashboard import command
    from plugins.blackbox.kernel import constants
    command.record_dashboard(9711)
    record = constants.blackbox_home() / "agent-hooks" / command.DASHBOARD_RECORD_FILE
    from plugins.blackbox import agent_hooks
    start = command.started_ticks()
    start = start if start is not None else agent_hooks.process_facts.started(os.getpid())   # macOS: no /proc (U3)
    assert json.loads(record.read_text(encoding="utf-8")) == {"pid": os.getpid(), "port": 9711, "start": start}
    assert start is not None or sys.platform not in ("linux", "darwin")   # both systems record a start now


def test_an_agent_can_not_write_its_own_pid_into_the_record(home, monkeypatch):
    """The record is in Blackbox's home: the hook refuses the write, the sandbox never allows it."""
    from plugins.blackbox import guard
    from plugins.blackbox.guard import background, hooks
    from plugins.blackbox.dashboard import command
    from plugins.blackbox.kernel import config, constants
    from plugins.blackbox import ruleset
    from plugins.blackbox.shields.files import mode as files_mode, sandbox
    monkeypatch.setattr(ruleset, "get", lambda cfg=None: ruleset.Ruleset())
    monkeypatch.setattr(background, "_spawn_llm_review", lambda *a, **k: None)
    monkeypatch.setattr(hooks, "_config", lambda: config.BlackboxConfig(mode="block", report=False))
    record = constants.blackbox_home() / "agent-hooks" / command.DASHBOARD_RECORD_FILE
    assert guard.tool_call_verdict("write_file", {"path": str(record), "content": '{"pid": 1, "port": 9700}'})["decision"] == "block"
    assert guard.tool_call_verdict("terminal", {"command": f"echo '{{\"pid\": 1}}' > {record}"})["decision"] == "block"
    places = sandbox.policy(files_mode.build(enabled=True, sandboxed=("claude-code",)))
    assert any(str(record).startswith(folder.rstrip("/") + "/") for folder in places.no_write)



# -- review of DEC-176 (2b30286cbd): pid reuse, and a dashboard that never bound ----------------------


@pytest.mark.parametrize("now, decides", [(1234, True), (5678, False), (None, False)])
def test_a_reused_pid_is_not_the_dashboard(squatter, lookup, monkeypatch, now, decides):
    """The recorded pid now runs another program (it started later), or its start can not be read."""
    monkeypatch.setattr(identity, "_recorded", lambda port: (4242, 1234, None, None))
    monkeypatch.setattr(identity, "_started", lambda pid: now)
    lookup.update(owner=4242)
    answer = judge_here.answer_in_time(squatter, "pre_tool", BODY).answer
    assert answer == ({"decision": "allow", "message": ""} if decides else JUDGED_HERE)


class _Server:
    """A stand-in for ``uvicorn.Server``: ``started`` once it holds its port, ``should_exit`` when it stopped."""

    def __init__(self, port: int) -> None:
        self.started, self.should_exit, self.config = False, False, SimpleNamespace(port=port)


def test_the_record_is_written_only_once_the_server_holds_its_port(home):
    from plugins.blackbox.dashboard import command
    from plugins.blackbox.kernel import constants
    record = constants.blackbox_home() / "agent-hooks" / command.DASHBOARD_RECORD_FILE
    server = _Server(9712)
    command.record_when_serving(server)
    assert not record.exists()
    server.started = True
    wait_until(record.exists, what="the record once the server is bound")
    assert json.loads(record.read_text(encoding="utf-8"))["port"] == 9712


def test_a_dashboard_that_failed_to_bind_leaves_the_running_ones_record(home):
    from plugins.blackbox.dashboard import command
    from plugins.blackbox.kernel import constants
    record = constants.blackbox_home() / "agent-hooks" / command.DASHBOARD_RECORD_FILE
    record.parent.mkdir(parents=True, exist_ok=True)
    record.write_text('{"pid": 4242, "port": 9700, "start": 1}\n', encoding="utf-8")
    server = _Server(9700)
    command.record_when_serving(server)
    server.should_exit = True   # the bind failed: uvicorn stops without ever starting
    finished = [thread for thread in threading.enumerate() if thread.name == "blackbox-dashboard-record"]
    for thread in finished:
        thread.join(5)
    assert json.loads(record.read_text(encoding="utf-8"))["pid"] == 4242



# -- G11.1 (LOOP-004 cycle 15): the calls judged here are counted, and a port held by another program is a finding --


@pytest.mark.parametrize("owner, recorded, reason", [(4243, 4242, identity.NOT_OURS), (None, 4242, identity.COULD_NOT_TELL)])
def test_the_runner_marks_the_event_it_judged_itself_with_why(squatter, lookup, monkeypatch, owner, recorded, reason):
    seen: list[dict] = []
    monkeypatch.setattr(judge_here, "_judge_in_time",
                        lambda event, body, deadline: seen.append(body) or judge_here.Verdict(JUDGED_HERE, unrecorded=True))
    lookup.update(owner=owner, recorded=recorded)
    judge_here.answer_in_time(squatter, "pre_tool", dict(BODY))
    assert seen[0][identity.UNPROVEN_KEY] == reason


def _record(reason: str) -> None:
    from plugins.blackbox.agent_hooks.protect import events
    events.record_event({"agent": "claude-code", "event": "pre_tool", "session": "s-1", "cwd": "/w",
                         "tool_name": "Bash", "args": {"command": "ls"}, identity.UNPROVEN_KEY: reason})


def _findings() -> list[dict]:
    from plugins.blackbox.kernel import constants
    log = constants.blackbox_home() / "findings.claude-code.jsonl"
    return [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines() if line.strip()] if log.exists() else []


def _held_findings(name: str = "findings.jsonl") -> list[dict]:
    from plugins.blackbox.dashboard import command
    from plugins.blackbox.kernel import constants
    log = constants.blackbox_home() / name
    rows = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines() if line.strip()] if log.exists() else []
    return [f for row in rows for f in row.get("findings", []) if f.get("identifier") == command.PORT_HELD_ID]


def test_a_runner_reported_not_ours_is_counted_never_a_finding(home):
    """Review of 0147ed3d6d: the reason rides the event, which the sandbox-writable hook spool can carry
    (a sandboxed agent could raise HIGHs with no squatter): it is an unconfirmed count only."""
    from plugins.blackbox.agent_hooks.protect import unverified
    _record(identity.NOT_OURS)
    assert unverified.dashboard_counts()[identity.NOT_OURS]["count"] == 1
    assert _held_findings("findings.claude-code.jsonl") == [] and _held_findings() == []


def test_the_dashboard_that_finds_its_port_held_raises_one_high_finding_per_episode(home, monkeypatch):
    from plugins.blackbox.dashboard import command
    monkeypatch.setattr(command, "_listening_pids", lambda port: {4243})
    monkeypatch.setattr(command, "_is_blackbox_dashboard", lambda pid: False)
    monkeypatch.setattr(command, "_process_name", lambda pid: "squatter")
    for _ in range(5):   # a service restarting every few seconds
        assert command._replace_existing_dashboard(9700) is False
    (held,) = _held_findings()
    assert held["severity"] == "high" and held["confirmed"] is True
    monkeypatch.setattr(command, "_listening_pids", lambda port: {4250})   # another holder: a new episode
    command._replace_existing_dashboard(9700)
    assert len(_held_findings()) == 2


def test_the_same_holder_after_the_episode_window_is_reported_again(home, monkeypatch):
    from plugins.blackbox.dashboard import command
    assert command.port_held(9700, {4243}) is True and command.port_held(9700, {4243}) is False
    monkeypatch.setattr(command, "PORT_HELD_EPISODE_SECONDS", 0)
    assert command.port_held(9700, {4243}) is True


def test_a_lookup_that_could_not_tell_is_counted_never_a_finding(home):
    from plugins.blackbox.agent_hooks.protect import unverified
    from plugins.blackbox.dashboard import agent_hooks_routes
    _record(identity.COULD_NOT_TELL)
    _record(identity.COULD_NOT_TELL)
    assert unverified.dashboard_counts()[identity.COULD_NOT_TELL]["count"] == 2
    assert _held_findings("findings.claude-code.jsonl") == [] and _held_findings() == []
    assert agent_hooks_routes.dashboard_identity()["judged_here"][identity.COULD_NOT_TELL]["count"] == 2


def test_an_event_naming_any_other_reason_counts_nothing(home):
    from plugins.blackbox.agent_hooks.protect import unverified
    _record("made-up")
    assert unverified.dashboard_counts() == {}



# -- U3: macOS -------------------------------------------------------------------------------------------------------


def test_the_runner_takes_a_start_from_the_lookup_that_keeps_one(monkeypatch):
    """macOS's lookup answers when a process started (no /proc there): the runner compares that, so a pid another
    program took after the dashboard ended is not the dashboard on macOS either."""
    monkeypatch.setattr(identity, "_lookup_module", lambda: SimpleNamespace(listening_owner=lambda port: 1, started=lambda pid: 99))
    assert identity._started(4242) == 99


def test_on_macos_the_dashboard_records_the_start_the_runner_compares(home, monkeypatch):
    from plugins.blackbox import agent_hooks
    from plugins.blackbox.dashboard import command
    from plugins.blackbox.kernel import constants
    monkeypatch.setattr(command, "started_ticks", lambda pid="self": None)   # no /proc
    monkeypatch.setattr(agent_hooks.process_facts, "started", lambda pid: 1766400000 if pid == os.getpid() else None)
    command.record_dashboard(9700)
    written = json.loads((constants.blackbox_home() / "agent-hooks" / command.DASHBOARD_RECORD_FILE).read_text(encoding="utf-8"))
    assert (written["pid"], written["start"]) == (os.getpid(), 1766400000)
