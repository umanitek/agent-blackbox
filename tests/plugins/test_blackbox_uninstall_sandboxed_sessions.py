"""Uninstall names the agent sessions still running in Blackbox's sandbox (FIX-0602, BB-006).

A person's Mac, 2026-11-27: after an uninstall the hooks and files were gone, but Claude Code sessions
started through the sandbox launcher stayed under the sandbox for the rest of their life (no OS
takes a running process out of one) and uninstall said nothing about them. It now names each one
still running and says to restart it. These tests start real processes carrying the launcher's
mark and read them the way uninstall does.
"""

from __future__ import annotations

import os
import subprocess
import sys

import psutil
import pytest

from plugins.blackbox import agent_hooks
from plugins.blackbox.agent_hooks.observe import launched
from plugins.blackbox.kernel import constants
from plugins.blackbox.setup import uninstall
from tests.waiting import wait_until

DIGEST = "cd" * 32


@pytest.fixture
def profile(tmp_path, monkeypatch):
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "blackbox-home"))
    folder = constants.blackbox_home() / "sandbox" / "profiles"
    folder.mkdir(parents=True)
    path = folder / "claude-code.sb"
    path.write_text(f";; blackbox agent sandbox\n;; sha256:{DIGEST}\n(version 1)\n", encoding="utf-8")
    return path


_AGENT = ("import subprocess, sys, time; "
          "child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)']); time.sleep(60)")


def _start(env_value: str) -> subprocess.Popen:
    """An agent-like process with a child of its own, both carrying *env_value*. A Python, not
    /bin/sh: macOS does not show the environment of its own protected system programs, and an
    agent (node, a CLI) is never one."""
    env = {**os.environ, launched.PROFILE_ENV: env_value}
    return subprocess.Popen([sys.executable, "-c", _AGENT], env=env)


@pytest.mark.skipif(sys.platform not in ("darwin", "linux"), reason="reads another process's environment")
def test_a_session_the_launcher_started_is_named_once_and_a_forged_mark_is_not(profile, tmp_path):
    agent = _start(f"{profile}#{DIGEST}")
    forged = _start(f"{tmp_path / 'elsewhere.sb'}#{DIGEST}")
    try:
        wait_until(lambda: any(run.pid == agent.pid for run in agent_hooks.still_sandboxed()),
                   what="the launched session to be listed")
        wait_until(lambda: len(psutil.Process(agent.pid).children()) == 1, what="the agent's child")
        pids = [run.pid for run in agent_hooks.still_sandboxed()]
        assert pids == [agent.pid]           # once: its child is not named again; the forged one not at all
    finally:
        for proc in (agent, forged):
            proc.kill()
            proc.wait(timeout=10)


def test_uninstall_says_which_sessions_to_restart_before_and_after(profile, monkeypatch, capsys):
    monkeypatch.setattr(agent_hooks, "still_sandboxed",
                        lambda: [launched.SandboxedProcess(4242, "claude")])
    plan = uninstall.build_plan(purge=False, keep_logs=False)
    assert plan.sandboxed == ("claude (process 4242)",)
    before = "\n".join(uninstall.describe(plan))
    assert "claude (process 4242)" in before and "start these again" in before
    monkeypatch.setattr(uninstall, "build_plan", lambda **_: plan)
    monkeypatch.setattr(uninstall, "installed", lambda _plan: True)
    monkeypatch.setattr(uninstall, "execute", lambda _plan, **_: [])
    args = type("Args", (), {"purge": False, "keep_logs": False, "dry_run": False, "yes": True, "remove_host": False})()
    assert uninstall.cmd_uninstall(args) == 0
    out = capsys.readouterr().out.strip().splitlines()
    assert "claude (process 4242)" in out[-1]                          # the last thing said


def test_nothing_running_in_the_sandbox_adds_nothing(profile, monkeypatch):
    monkeypatch.setattr(agent_hooks, "still_sandboxed", list)
    plan = uninstall.build_plan(purge=False, keep_logs=False)
    assert uninstall.restart_note(plan) == [] and "sandbox" not in "\n".join(uninstall.describe(plan)).lower()
