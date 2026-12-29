"""Recording a finding never moves the output of the program Blackbox runs in (BB-177).

``desktop.announce_findings`` tells open Hermes Desktop windows about a finding through Hermes's plugin events, which
import Hermes's window server; that module makes ``sys.stdout`` the error stream for the whole process when it is
imported. A program that is no window server lost its output from its first finding on: ``hermes chat -Q -q …`` answered
on the error stream, so a script that captured the answer got nothing.

Each case is a process of its own, because what is judged is where that process's output goes. Nothing is executed.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from plugins.blackbox import agent_hooks
from plugins.blackbox.agent_hooks.protect import judge_here

ROOT = Path(__file__).resolve().parents[2]
ANSWER = "THE ANSWER"
READS_A_KEY = {"command": "cat ~/.ssh/id_rsa"}
SETUP = f"""
import sys
sys.path.insert(0, {str(ROOT)!r})
from plugins.blackbox import audit, guard, ruleset
from plugins.blackbox.ruleset import build_from_rows
rules = build_from_rows([])
ruleset.get, ruleset.map_readable = (lambda *a, **k: rules), (lambda *a, **k: True)
def a_finding():
    guard.on_pre_tool_call(tool_name="terminal", args={READS_A_KEY!r})
    assert audit.count_findings() > 0, "no finding was recorded: this proves nothing"
"""
PLAIN = SETUP + f"a_finding()\nprint({ANSWER!r})\n"
HERMES_ONE_SHOT = SETUP + f"""
from types import SimpleNamespace
from hermes_cli.cli_single_query import _run_quiet_single_query
def turn(**_kwargs):
    a_finding()
    return {{"final_response": {ANSWER!r}, "messages": [], "completed": True}}
agent = SimpleNamespace(run_conversation=turn, session_id="s", platform="cli")
_run_quiet_single_query(SimpleNamespace(agent=agent, session_id="s", conversation_history=[]), "hello")
"""

#: Hermes Desktop's backend: its window server is loaded, and one window is connected.
WINDOW_SERVER = SETUP + """
import json, tui_gateway.server as windows
class Window:
    def write(self, frame):
        sys.__stdout__.write(json.dumps(frame) + "\\n")
        return True
    def close(self):
        pass
windows.register_live_transport(Window())
a_finding()
"""


@pytest.fixture
def homes(tmp_path, monkeypatch):
    for name, value in (("HOME", tmp_path), ("HERMES_HOME", tmp_path / "hermes"), ("BLACKBOX_HOME", tmp_path / "bb"),
                        ("BLACKBOX_MODE", "audit"), ("BLACKBOX_REPORT", "0"), ("BLACKBOX_OSV_LOOKUP", "0")):
        monkeypatch.setenv(name, str(value))
    (tmp_path / "hermes").mkdir()
    return tmp_path


@pytest.mark.parametrize("program", [PLAIN, HERMES_ONE_SHOT], ids=["a plain program", "hermes chat -Q -q"])
def test_a_program_still_answers_on_its_output_after_a_finding(homes, program):
    done = subprocess.run([sys.executable, "-c", program], capture_output=True, text=True, timeout=90, cwd=homes, check=False)
    assert "no finding was recorded" not in done.stderr
    assert done.stdout.strip() == ANSWER, done.stderr[-2000:]


def test_an_open_hermes_desktop_window_still_hears_of_a_finding(homes):
    done = subprocess.run([sys.executable, "-c", WINDOW_SERVER], capture_output=True, text=True, timeout=90, cwd=homes, check=False)
    assert done.stdout.count("plugin.blackbox.finding") == 1, done.stderr[-2000:]


def test_the_hook_runner_answers_the_agent_on_its_output_after_a_finding(homes):
    """The installed runner, judging with this plugin and no dashboard: its answer is what the agent reads."""
    folder = Path(agent_hooks.install_runner()).parent
    call = {"session_id": "s", "cwd": str(homes), "tool_name": "Bash",
            "tool_input": {"command": "blackbox uninstall --yes"}}   # refused in every mode
    done = subprocess.run([sys.executable, "-I", "-S", str(folder / "runner.py"), "claude-code", "pre_tool", "http://127.0.0.1:9"],
                          input=json.dumps(call), capture_output=True, text=True, timeout=60, check=False)
    answer = json.loads(done.stdout)["hookSpecificOutput"]
    assert answer["permissionDecision"] == "deny" and judge_here.NOT_READ not in str(answer), answer
