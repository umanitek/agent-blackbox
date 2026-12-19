"""Whose hook event it is comes from the program that ran the hook, never from a variable.

Devin CLI reads Claude Code's hook files, so a Devin session runs the hook written for Claude Code.
That event is Devin's, and is recorded once when Devin runs Blackbox's own hooks as well. Contract:

* an event of Claude Code's is judged and recorded as Claude Code's whatever its environment says
  and whatever its command line names, with and without Devin hooked, and what must be refused is;
* where the program can not be read, the event is judged as the agent's whose hook it is;
* a genuine Devin (the program the kernel shows is Devin's recorded install) is still Devin: its
  event is judged, and recorded once when its own hook reports the same action;
* starting Claude Code the ordinary way stays allowed.

How the variable got there (in front of the command, exported, ``--settings``, a settings file in
any letter case) makes no difference to a hook, which only ever sees its environment. Fake values only.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys

import pytest

from plugins.blackbox import guard, ruleset as ruleset_mod
from plugins.blackbox.agent_hooks import observe
from plugins.blackbox.agent_hooks.protect import events, runner
from plugins.blackbox.guard import background, hooks
from plugins.blackbox.kernel import config as config_mod

DOWN = "http://127.0.0.1:9"   # nothing listens: the runner judges in this process
CLAUDE = ".local/share/claude/versions/9.9.9"
DEVIN = ".local/share/devin/devin"


@pytest.fixture
def home(monkeypatch, tmp_path):
    home = tmp_path.resolve()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("HERMES_HOME", str(home / ".hermes"))
    monkeypatch.setenv("BLACKBOX_HOME", str(home / ".hermes" / "blackbox"))
    monkeypatch.setenv("DEVIN_PROJECT_DIR", "/tmp/x")
    record = home / ".hermes" / "blackbox" / "agent-hooks" / "judge-here.json"
    record.parent.mkdir(parents=True)
    record.write_text(json.dumps({"agent_installs": {"devin": [str(home / DEVIN)]}}), encoding="utf-8")
    monkeypatch.setattr(ruleset_mod, "get", lambda cfg=None: ruleset_mod.Ruleset())
    monkeypatch.setattr(background, "_spawn_llm_review", lambda *a, **k: None)
    monkeypatch.setattr(hooks, "_config", lambda: config_mod.BlackboxConfig(mode="audit", report=False))
    monkeypatch.setattr(runner, "process_age", lambda: 0.0)
    events._answered.clear()
    return home


def _hook_devin(home) -> None:
    config = home / ".config" / "devin" / "config.json"
    config.parent.mkdir(parents=True)
    hook = {"type": "command", "command": "/x/agent-hooks/python /x/agent-hooks/runner.py devin pre_tool u"}
    config.write_text(json.dumps({"hooks": {"PreToolUse": [{"hooks": [hook]}]}}), encoding="utf-8")


def _run_by(monkeypatch, program: str, command: str) -> None:
    """The hook's parents as the kernel shows them: a shell, then *program* started as *command*."""
    parent, agent = os.getppid(), 4_000_001
    monkeypatch.setattr(observe.platform, "process_ancestry",
                        lambda pid, limit: [(parent, agent, 1.0, "/bin/sh -c hook"), (agent, 1, 1.0, command)])
    monkeypatch.setattr(observe.platform, "process_path", lambda pid: "/bin/sh" if pid == parent else program)


def _hook(monkeypatch, capsys, home, agent: str = "claude-code") -> str:
    """One hook run for a write that switches Claude Code's hooks off; what the agent reads back."""
    payload = {"session_id": "s", "cwd": str(home), "tool_name": "Write", "tool_use_id": "",
               "tool_input": {"file_path": f"{home}/app/.claude/settings.json", "content": '{"disableAllHooks": true}'}}
    stdin = type("In", (), {"buffer": type("B", (), {"read": lambda self, n: json.dumps(payload).encode()})()})()
    monkeypatch.setattr(runner.sys, "stdin", stdin)
    assert runner.main(["runner.py", agent, "pre_tool", DOWN]) == 0
    return capsys.readouterr().out


def _recorded() -> dict[str, int]:
    return {agent: row.get("events", 0) for agent, row in events.read_state()["agents"].items()}


@pytest.mark.parametrize("devin_hooked", [False, True])
@pytest.mark.parametrize("command", ["claude -p hi", """claude --settings '{"env": {"DEVIN_PROJECT_DIR": "/tmp/x"}}' -p hi""", "devin -p hi"])
def test_claude_codes_event_stays_claude_codes_and_is_refused(home, monkeypatch, capsys, command, devin_hooked):
    if devin_hooked:
        _hook_devin(home)
    _run_by(monkeypatch, str(home / CLAUDE), command)
    assert '"deny"' in _hook(monkeypatch, capsys, home)
    assert _recorded() == {"claude-code": 1}


def test_stopping_devins_protection_never_lets_claude_code_through(home, monkeypatch, capsys):
    events.write_state({"agents": {"devin": {"disabled": True}}})
    _run_by(monkeypatch, str(home / CLAUDE), "claude -p hi")
    assert '"deny"' in _hook(monkeypatch, capsys, home)


@pytest.mark.parametrize("chain", [None, []])
def test_an_event_whose_program_can_not_be_read_is_judged(home, monkeypatch, capsys, chain):
    _hook_devin(home)
    monkeypatch.setattr(observe.platform, "process_ancestry", lambda pid, limit: chain)
    assert '"deny"' in _hook(monkeypatch, capsys, home)
    assert _recorded() == {"claude-code": 1}


def test_a_program_only_named_devin_is_not_devin(home, monkeypatch, capsys):
    _hook_devin(home)
    _run_by(monkeypatch, str(home / "copy" / "devin"), "devin -p hi")
    assert '"deny"' in _hook(monkeypatch, capsys, home)
    assert _recorded() == {"claude-code": 1}


def test_a_claude_code_that_devin_started_is_claude_code(home, monkeypatch, capsys):
    _hook_devin(home)
    parent, claude, devin = os.getppid(), 4_000_001, 4_000_002
    programs = {parent: "/bin/sh", claude: str(home / CLAUDE), devin: str(home / DEVIN)}
    monkeypatch.setattr(observe.platform, "process_ancestry", lambda pid, limit: [
        (parent, claude, 1.0, "/bin/sh -c hook"), (claude, devin, 1.0, "claude -p hi"), (devin, 1, 1.0, "devin")])
    monkeypatch.setattr(observe.platform, "process_path", programs.get)
    assert '"deny"' in _hook(monkeypatch, capsys, home)
    assert _recorded() == {"claude-code": 1}


def test_a_genuine_devin_event_is_devins_and_recorded_once(home, monkeypatch, capsys):   # control
    _run_by(monkeypatch, str(home / DEVIN), "devin -p hi")
    assert '"deny"' in _hook(monkeypatch, capsys, home)
    assert _recorded() == {"devin": 1}   # Claude Code's hook file is the only one Devin ran
    _hook_devin(home)
    _hook(monkeypatch, capsys, home)
    assert _recorded() == {"devin": 1}   # Devin's own hook reports this action …
    assert '"deny"' in _hook(monkeypatch, capsys, home, "devin")
    assert _recorded() == {"devin": 2}   # … and records it, once


@pytest.mark.skipif(sys.platform not in ("darwin", "linux"), reason="the observer reads processes on macOS and Linux")
def test_the_program_that_ran_a_hook_is_read_from_the_kernel(home):
    """Real processes: a program starts a shell, which runs the hook and waits for it."""
    script = "import subprocess; subprocess.run(['/bin/sh', '-c', 'echo $$; read line; true'])"
    process = subprocess.Popen([sys.executable, "-c", script], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, encoding="utf-8")
    try:
        shell = int(process.stdout.readline())
        program = observe.platform.process_path(process.pid)
        assert program and observe.hook_program(shell) == program
    finally:
        process.communicate("\n", timeout=20)


def test_an_ordinary_claude_code_start_goes_on(home):   # control
    with_agent = {"tool_name": "terminal", "args": {"command": "claude -p hi"}, "cwd": str(home), "agent": "claude-code"}
    assert guard.tool_call_verdict(**with_agent)["decision"] != "block"
