"""A coding agent's hook answers inside its budget whatever the dashboard does, and never with a
weaker verdict because the dashboard was slow (``agent_hooks.protect.asking``).

Linux round L7 (BB-LINUX-PENDING-7582d0, Medium): on the busy VM Gemini CLI said "Hook timed out
after 10000ms" — the dashboard did not answer, the runner's own judgement (the plugin's, with the
same verified-graph lookup) then took 15 s, and Gemini, which RUNS a call once it stops waiting,
installed the graph-listed ``easy-day-js@1.11.21``. Every agent is told to wait 10 s; the runner
now answers by ``BUDGET_SECONDS`` (6.5 s): the dashboard first, then its own judgement, a tool call
not judged by then refused — and a locally judged event is recorded after the answer, off the
critical path.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest
from _blackbox_long_installed import long_installed

from plugins.blackbox import agent_hooks, audit
from plugins.blackbox import ruleset as ruleset_mod
from plugins.blackbox.agent_hooks.protect import events, identity, judge_here, runner, spool
from plugins.blackbox.guard import background as guard_background
from plugins.blackbox.guard import hooks as guard_hooks
from plugins.blackbox.guard import reporting as guard_reporting
from plugins.blackbox.kernel import config as config_mod
from plugins.blackbox.ruleset import Ruleset
from tests.waiting import wait_until

LISTED = "npm:easy-day-js@1.11.21"
RULES = {LISTED: {"identifier": "dep:npm:easy-day-js@1.11.21", "severity": "critical", "kind": "malware",
                  "name": "SafeDep malicious package: npm/easy-day-js@1.11.21", "source": "public"}}
DOWN = "http://127.0.0.1:9"   # nothing listens on the discard port
INSTALL = {"session_id": "l7-gm", "cwd": "/tmp", "hook_event_name": "BeforeTool", "tool_name": "run_shell_command",
           "tool_input": {"command": "npm install easy-day-js@1.11.21"}, "tool_call_id": "c1"}


@pytest.fixture
def machine(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    monkeypatch.setenv("HERMES_HOME", str(tmp_path / "hermes"))
    rules = Ruleset()
    rules.dependency = dict(RULES)
    monkeypatch.setattr(guard_hooks, "_config", lambda: config_mod.BlackboxConfig(mode="block", report=False, discover=False))
    monkeypatch.setattr(ruleset_mod, "get", lambda cfg=None: rules)
    monkeypatch.setattr(guard_background, "review_tool", lambda *a, **k: None)
    monkeypatch.setattr(guard_reporting, "_report_and_audit", lambda *a, **k: None)
    events._answered.clear()
    return tmp_path


def _run(monkeypatch, capsys, url: str, payload: dict) -> tuple[int, str, float]:
    monkeypatch.setattr(runner.sys, "stdin", type("In", (), {"buffer": type("B", (), {"read": lambda self, n: json.dumps(payload).encode()})()})())
    # WHY: the runner counts its budget from its own process start (a real hook is a fresh process
    # per call). Here it runs inside the long-lived test worker, whose age would eat the dashboard's
    # share on a slow runner (CI, PR #65: waited 3.06 s instead of 4 s), so it starts "now" as a hook would.
    monkeypatch.setattr(runner, "process_age", lambda: 0.0)
    began = time.monotonic()
    code = runner.main(["runner.py", "gemini-cli", "pre_tool", url])
    return code, capsys.readouterr().out, time.monotonic() - began


def _refused(out: str) -> bool:
    return json.loads(out).get("decision") == "deny"


def test_with_the_dashboard_stopped_a_graph_listed_package_is_still_refused_in_budget(machine, monkeypatch, capsys):
    _code, out, took = _run(monkeypatch, capsys, DOWN, INSTALL)
    assert _refused(out) and "easy-day-js" in out, out
    assert took < judge_here.BUDGET_SECONDS
    rows = [row for row in audit.read_findings(limit=20) if row.get("identifier") == RULES[LISTED]["identifier"]]
    assert rows and rows[0]["framework"] == "gemini-cli"      # recorded after the answer, not lost


#: How late past its 4 s share the runner may stop waiting for the dashboard, and past the 6.5 s budget it may
#: answer. WHY: the share ends on a socket deadline and the local judgement starts right after it, and a refusal made
#: at the budget is still printed after it (6.508 s on a loaded Mac, 8 ms over), so half a second is many times what
#: the load added while a runner that waits 4.5 s or more for the dashboard still fails. The agent waits 10 s
#: (``kernel.agent_hosts.HOOK_WAIT_SECONDS``). That the budget is kept is proven by the stuck and held judgements
#: below; this test proves the dashboard's share, measured where the local judgement starts.
DASHBOARD_SLACK, ANSWER_SLACK = 0.5, 0.5
#: Holds the slow dashboard's answer until the test is done with it.
_ANSWER = threading.Event()


class _SlowDashboard(BaseHTTPRequestHandler):
    """Answers its session at once and each event only once the test lets it (after the runner stopped waiting)."""

    def do_GET(self):
        self._send({"token": "t"})

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        _ANSWER.wait(30)
        self._send({"decision": "allow"})

    def _send(self, data):
        raw = json.dumps(data).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, *args):
        pass


def test_a_slow_dashboard_never_weakens_the_verdict(machine, monkeypatch, capsys):
    """The dashboard that answers too late is not waited for past its share of the budget; the
    runner's own judgement — the same checks, the same graph rules — refuses the listed package."""
    monkeypatch.setattr(identity, "prove_dashboard", lambda url, lookup=None, body=None: None)   # this test's own listener, proven (the proof: test_blackbox_hook_runner_dashboard_identity)
    judged_from, judge = [], judge_here._judge_in_time
    monkeypatch.setattr(judge_here, "_judge_in_time", lambda *a: judged_from.append(time.monotonic()) or judge(*a))
    server = HTTPServer(("127.0.0.1", 0), _SlowDashboard)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    began = time.monotonic()
    try:
        _code, out, took = _run(monkeypatch, capsys, f"http://127.0.0.1:{server.server_port}", INSTALL)
    finally:
        _ANSWER.set()
        server.shutdown()
    assert _refused(out), out   # the slow dashboard would have said allow
    assert judge_here.TIMEOUT_SECONDS - 0.2 < judged_from[0] - began < judge_here.TIMEOUT_SECONDS + DASHBOARD_SLACK
    assert took < judge_here.BUDGET_SECONDS + ANSWER_SLACK


# --- the installed runner copy, as an agent runs it --------------------------------------------

STUCK_EVENTS = '''
import threading
def judge(body):
    threading.Event().wait(600)   # a judgement that never finishes in time (an overloaded machine)
def bookkeep(judged):
    pass
'''

#: A judgement inside ONE long operation of the interpreter: no other thread of its process runs until it ends.
HOLDS_EVENTS = '''
import os, re
def judge(body):
    with open(os.environ["JUDGE_PID"], "w", encoding="utf-8") as mark:
        mark.write(str(os.getpid()))
    re.match(r"(a+)+$", "a" * 40 + "b")   # hours
def bookkeep(judged):
    pass
'''
ENDS_EVENTS = '''
import os
def judge(body):
    os._exit(3)   # the judging process ends without an answer
def bookkeep(judged):
    pass
'''
PRINTS_EVENTS = '''
def judge(body):
    print("a library that prints")
    return {"decision": "allow", "message": ""}, None
def bookkeep(judged):
    pass
'''
BROKEN_EVENTS = "raise ImportError('broken install')"

SLOW_RECORD_EVENTS = '''
import os, threading
def judge(body):
    return {"decision": "block", "message": "refused by the judgement"}, "judged"
def bookkeep(judged):
    threading.Event().wait(5)   # recording that takes long: the agent must not wait for it
    with open(os.environ["RECORDED_MARK"] + ".part", "w", encoding="utf-8") as mark:
        mark.write(judged)
    os.replace(os.environ["RECORDED_MARK"] + ".part", os.environ["RECORDED_MARK"])   # whole, never half
'''


def _fake_plugin(tmp_path: Path, events_source: str) -> Path:
    plugin = tmp_path / "fake-plugin"
    (plugin / "agent_hooks" / "protect").mkdir(parents=True)
    for package in (plugin / "agent_hooks", plugin / "agent_hooks" / "protect"):
        (package / "__init__.py").write_text("", encoding="utf-8")
    (plugin / "agent_hooks" / "protect" / "events.py").write_text(events_source, encoding="utf-8")
    return plugin


def _installed_runner(plugin: Path) -> Path:
    folder = Path(agent_hooks.install_runner()).parent
    (folder / judge_here.JUDGE_HERE_FILE).write_text(json.dumps({"plugin": str(plugin), judge_here.SPOOL_KEY: str(spool.folder()),
                                                                   "blackbox_home": os.environ["BLACKBOX_HOME"]}), encoding="utf-8")
    return folder / "runner.py"


def _hook(script: Path, env: dict) -> tuple[subprocess.CompletedProcess, float]:
    began = time.monotonic()
    done = subprocess.run([sys.executable, str(script), "gemini-cli", "pre_tool", DOWN], input=json.dumps(INSTALL),
                          capture_output=True, text=True, timeout=60, env={**os.environ, **env}, check=False)
    return done, time.monotonic() - began


def test_a_call_the_runner_could_not_judge_in_time_is_refused_never_left_to_run(machine):
    """The agent stops waiting at 10 s and then RUNS the call: the runner answers first, and the
    answer for a call it could not judge is a refusal."""
    done, took = _hook(_installed_runner(_fake_plugin(machine, STUCK_EVENTS)), {})
    assert json.loads(done.stdout)["decision"] == "deny" and "could not check this action in time" in done.stdout
    assert took < judge_here.BUDGET_SECONDS + 2.0   # an interpreter's start and exit on top of the budget
    assert took < 10.0                          # inside the 10 s every agent is told to wait


def _gone(pid: int) -> bool:
    try:
        os.kill(pid, 0)   # windows-footgun: ok -- POSIX tests
    except ProcessLookupError:
        return True
    return False


def test_a_judgement_that_holds_the_interpreter_is_stopped_at_the_budget_and_the_call_refused(machine):
    mark = machine / "judge-pid"
    done, took = _hook(_installed_runner(_fake_plugin(machine, HOLDS_EVENTS)), {"JUDGE_PID": str(mark)})
    assert json.loads(done.stdout)["decision"] == "deny" and "could not check this action in time" in done.stdout
    assert took < judge_here.BUDGET_SECONDS + 2.0
    wait_until(lambda: _gone(int(mark.read_text(encoding="utf-8"))), timeout=10)   # nothing is left running
    # WHY wait: the late call's record is written after the answer, off the critical path, so it can land after the
    # judging process is gone (the Mac, about 1 run in 2).
    wait_until(lambda: any(spool.folder().glob("*.json")), timeout=10)
    kept = [json.loads(path.read_text(encoding="utf-8")) for path in spool.folder().glob("*.json")]
    assert len(kept) == 1 and kept[0]["late"] is True and kept[0]["decided"] == "block"   # and it is on record


def test_a_judgement_that_ends_without_an_answer_refuses_and_a_broken_plugin_does_not(machine):
    done, _took = _hook(_installed_runner(_fake_plugin(machine, ENDS_EVENTS)), {})
    assert json.loads(done.stdout)["decision"] == "deny" and "could not finish checking" in done.stdout
    (machine / "fake-plugin" / "agent_hooks" / "protect" / "events.py").write_text(BROKEN_EVENTS, encoding="utf-8")
    script = _installed_runner(machine / "fake-plugin")
    long_installed(script.parent)
    done, _took = _hook(script, {})
    assert "deny" not in done.stdout and done.returncode == 0   # broken Blackbox: the agent keeps working
    (machine / "fake-plugin" / "agent_hooks" / "protect" / "events.py").write_text(PRINTS_EVENTS, encoding="utf-8")
    done, _took = _hook(_installed_runner(machine / "fake-plugin"), {})
    assert "deny" not in done.stdout and "library" not in done.stdout


def test_recording_a_locally_judged_call_never_delays_its_answer(machine):
    mark = machine / "recorded"
    done, took = _hook(_installed_runner(_fake_plugin(machine, SLOW_RECORD_EVENTS)), {"RECORDED_MARK": str(mark)})
    assert json.loads(done.stdout)["decision"] == "deny" and took < 4.0     # the 5 s record ran after the answer
    wait_until(mark.exists, timeout=30)
    assert mark.read_text(encoding="utf-8") == "judged"                     # and it was not lost


def test_the_budget_counts_from_the_process_start_the_agent_waited_from(tmp_path, monkeypatch):
    """bb-l7-u24 at load 10: the interpreter's start took up to 5 s and a budget counted from
    ``main()`` answered at 11.8 s — after the agent's 10 s wait. The kernel's start time is used."""
    stat, uptime = tmp_path / "stat", tmp_path / "uptime"
    ticks = os.sysconf("SC_CLK_TCK")
    stat.write_bytes(b"4242 (python3 (odd) name) S " + b" ".join(b"0" for _ in range(18)) + f" {100 * ticks} 0 0".encode())
    uptime.write_bytes(b"104.5 300.0\n")
    monkeypatch.setattr(identity.sys, "platform", "linux")
    monkeypatch.setattr(identity, "_SELF_STAT", str(stat))
    monkeypatch.setattr(identity, "_UPTIME", str(uptime))
    assert abs(identity.process_age() - 4.5) < 0.01          # started 100 s after boot, now 104.5
    monkeypatch.setattr(identity, "_UPTIME", str(tmp_path / "missing"))
    assert identity.process_age() == 0.0                       # unreadable: the runner's own start
