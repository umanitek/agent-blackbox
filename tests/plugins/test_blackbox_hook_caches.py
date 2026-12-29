"""The hook runner saves Python's compiled copies only where it may write (found in a live macOS round, 2026-12-25).

Inside the agent sandbox Blackbox's folders are closed to writes and the copies never exist, so every hook call tried
again: 6 refused writes by the runner, over 600 by the judgement it makes when the dashboard does not answer. They were
most of the recorded refusals. Outside the sandbox the copies stay: a local judgement takes about half the time with them.

``python -v`` names each copy it could not save. The folders are made read-only here, which is what the sandbox does to
them. Each case is a process of its own, as an agent starts the runner.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

from plugins.blackbox import agent_hooks
from plugins.blackbox.agent_hooks.protect import judge_here

pytestmark = pytest.mark.skipif(os.name != "posix" or os.geteuid() == 0, reason="needs a folder this user can not write")
DOWN = "http://127.0.0.1:9"
EVENTS = "def judge(body):\n    return {'decision': 'allow', 'message': ''}, None\ndef bookkeep(judged):\n    pass\n"
CALL = json.dumps({"session_id": "s", "cwd": "/tmp", "tool_name": "Bash", "tool_input": {"command": "ls"}})
#: Each process of a hook call: the script, its arguments, and what it reads.
PROCESSES = {"the runner": ("runner.py", ["claude-code", "pre_tool", DOWN]), "its own judgement": ("judge_apart.py", [])}


@pytest.fixture
def installed(tmp_path, monkeypatch):
    """The runner as Blackbox installs it, judging with a stand-in plugin: ``(its folder, the plugin's)``."""
    for name, value in (("HOME", tmp_path), ("BLACKBOX_HOME", tmp_path / "bb"), ("HERMES_HOME", tmp_path / "hermes")):
        monkeypatch.setenv(name, str(value))
    protect = tmp_path / "stand-in" / "agent_hooks" / "protect"
    protect.mkdir(parents=True)
    for package in (protect.parent, protect):
        (package / "__init__.py").write_text("", encoding="utf-8")
    (protect / "events.py").write_text(EVENTS, encoding="utf-8")
    folder = Path(agent_hooks.install_runner()).parent
    named = json.loads((folder / judge_here.JUDGE_HERE_FILE).read_text(encoding="utf-8"))
    (folder / judge_here.JUDGE_HERE_FILE).write_text(json.dumps({**named, "plugin": str(tmp_path / "stand-in")}), encoding="utf-8")
    folders = [folder, protect.parent, protect]
    yield folders
    for each in folders:
        each.chmod(0o755)


def _run(folder: Path, process: str) -> subprocess.CompletedProcess:
    script, args = PROCESSES[process]
    return subprocess.run([sys.executable, "-I", "-S", "-v", str(folder / script), *(args or [str(time.time() + 30)])], input=CALL,
                          capture_output=True, text=True, timeout=60, check=False)


@pytest.mark.parametrize("process", PROCESSES)
def test_where_the_folders_are_closed_no_copy_is_tried(installed, process):
    for each in installed:
        each.chmod(0o555)
    done = _run(installed[0], process)
    tried = [line for line in done.stderr.splitlines() if "could not create" in line]
    assert done.returncode == 0 and "import 'judge_here'" in done.stderr, done.stderr[-1500:]
    assert not tried, tried


@pytest.mark.parametrize("process", PROCESSES)
def test_where_the_folders_are_open_the_copies_are_kept(installed, process):
    assert _run(installed[0], process).returncode == 0
    assert list(installed[0].glob("__pycache__/judge_here.*.pyc"))


def test_loading_the_runner_as_a_module_changes_nothing_for_the_program_it_is_in():
    code = ("import sys; sys.dont_write_bytecode = False\n"
            "from plugins.blackbox.agent_hooks.protect import judge_apart, runner\nprint(sys.dont_write_bytecode)")
    done = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=60, check=False,
                          cwd=Path(__file__).resolve().parents[2])
    assert done.stdout.strip() == "False", done.stderr[-1500:]
