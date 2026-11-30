"""A hook launcher that finds no Python leaves a trace, and the next hook watch reports it (FIX-0561).

The launcher lets the agent go on when no Python is left to run the hook (fail-open, by design).
After the engine copy it named was replaced, every call passed in Block mode and nothing showed
it. It now writes the time into a mark; the hook watch records one HIGH finding and clears it.
"""

from __future__ import annotations

import subprocess
import sys

import pytest

from plugins.blackbox import agent_hooks
from plugins.blackbox.agent_hooks import judge_python
from plugins.blackbox.agent_hooks.protect import hook_watch


@pytest.fixture
def no_python_left(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("HERMES_HOME", str(tmp_path / "hermes-home"))
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "blackbox-home"))
    monkeypatch.setattr(judge_python, "judgement_pythons", list)
    monkeypatch.setattr(sys, "executable", str(tmp_path / "replaced-engine" / "bin" / "python3"))   # gone
    recorded = []
    monkeypatch.setattr(agent_hooks.audit, "record_for", lambda framework, **kw: recorded.append((framework, kw)))
    return recorded


def _run_launcher() -> subprocess.CompletedProcess:
    launcher = agent_hooks._python()
    return subprocess.run([str(launcher), "runner.py", "claude-code", "pre"], capture_output=True, text=True,
                          timeout=30, check=False, env={"PATH": "/usr/bin:/bin"})


def test_a_launcher_with_no_python_lets_the_agent_go_on_and_leaves_the_time(no_python_left):
    done = _run_launcher()
    assert done.returncode == 0                                   # fail-open stays: the agent is never bricked
    assert hook_watch.no_python_mark().read_text(encoding="utf-8").strip().endswith("Z")


def test_the_next_hook_watch_records_it_once_as_a_high_finding(no_python_left):
    _run_launcher()
    agent_hooks.keep_hooks()
    findings = [finding for _framework, kw in no_python_left for finding in kw["findings"]]
    assert [(f["identifier"], f["severity"]) for f in findings] == [(hook_watch.NO_PYTHON_ID, "high")]
    assert not hook_watch.no_python_mark().exists()
    agent_hooks.keep_hooks()
    assert len(no_python_left) == 1                               # said once, not at every look
