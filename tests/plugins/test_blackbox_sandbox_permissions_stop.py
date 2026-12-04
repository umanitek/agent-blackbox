"""Sandbox permissions — stopping a program for a sandboxed agent (``stop-processes``, ask by default)
(plugins/blackbox/shields/files/sandbox/brokered/stop.py, platform/macos/processes.py,
agent_hooks/protect/sandbox_errors.py; design "Sandbox permissions" 2026-11-23, build step 14, local-only).

Contracts (red on the base ed4152ceac: a refused kill stayed refused, with no way to stop a stray
dev server or a port holder from inside the sandbox):
* the hook reads the process id from each shell's refused kill;
* never stopped, whatever the permission: process 1, Blackbox itself, macOS's own programs,
  another user's process, another AI agent — and one no longer running;
* allow → Blackbox stops it at once; ask → ONE request naming it, and Blackbox stops it when the
  person allows it; block → nothing;
* a REAL child process this test started is stopped when allowed.
"""

from __future__ import annotations

import importlib
import os
import subprocess
import sys

import pytest

from plugins.blackbox.agent_hooks.protect import sandbox_errors
from plugins.blackbox.kernel import config as config_mod
from plugins.blackbox.shields.files import sandbox
from plugins.blackbox.shields.files.sandbox import permissions, platform as sandbox_platform
from plugins.blackbox.shields.files.sandbox.brokered import stop
from plugins.blackbox.shields.files.sandbox.permissions import requests


@pytest.fixture(autouse=True)
def setting(monkeypatch, tmp_path):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    state: dict = {}
    monkeypatch.setattr(config_mod, "_blackbox_entry", lambda: state)
    requests.reset()
    yield state
    requests.reset()


@pytest.mark.parametrize("output", ["kill:1: kill 8240 failed: operation not permitted",
                                    "bash: kill: (8240) - Operation not permitted", "sh: 1: kill: 8240: Operation not permitted"])
def test_the_hook_reads_the_process_id_from_each_shells_refusal(output):
    [found] = sandbox_errors.refusals(output)
    assert (found.kind, found.name) == (sandbox_errors.SIGNAL, "8240")


def _facts(monkeypatch, uid=None, path="/opt/homebrew/bin/node", args="node server.js"):
    facts = sandbox_platform.ProcessFacts(os.getuid() if uid is None else uid, path, args)
    monkeypatch.setattr(sandbox_platform, "describe", lambda pid: facts)
    stopped: list = []
    monkeypatch.setattr(sandbox_platform, "terminate", lambda pid, confirm: confirm() and (stopped.append(pid) or True))
    return stopped


def _on(monkeypatch, system: str) -> None:
    """Judge as on *system* ("macos" / "linux"), whatever OS runs the test: that OS's own programs
    and the name a sentence gives it (``platform/<os>/processes.py``)."""
    processes = importlib.import_module(f"plugins.blackbox.shields.files.sandbox.platform.{system}.processes")
    monkeypatch.setattr(sandbox_platform, "is_system", processes.is_system)
    monkeypatch.setattr(sandbox_platform, "SYSTEM_NAME", processes.SYSTEM_NAME)


@pytest.mark.parametrize("system, change, why", [
    ("macos", {"uid": 0}, "another user"),
    ("macos", {"path": "/System/Library/CoreServices/Finder.app/Contents/MacOS/Finder"}, "part of macOS"),
    ("macos", {"path": "/usr/libexec/sshd-session"}, "part of macOS"), ("macos", {"args": "claude --resume"}, "another AI agent"),
    ("macos", {"path": "/usr/local/bin/codex"}, "another AI agent"),
    ("linux", {"uid": 0}, "another user"), ("linux", {"path": "/usr/lib/systemd/systemd"}, "part of Linux"),
    ("linux", {"path": "/usr/libexec/sshd-session"}, "part of Linux"), ("linux", {"path": "/usr/bin/gnome-shell"}, "part of Linux"),
    ("linux", {"args": "claude --resume"}, "another AI agent"),
])
def test_what_is_never_stopped(monkeypatch, system, change, why):
    _on(monkeypatch, system)
    _facts(monkeypatch, **change)
    assert why in stop.never(4242)


def test_a_linux_machine_is_never_called_macos(monkeypatch):
    """CI on Linux (PR #63): the refusal named macOS on a Linux machine."""
    _on(monkeypatch, "linux")
    _facts(monkeypatch, path="/usr/sbin/sshd")
    assert stop.never(4242) == "it is part of Linux" and "macOS" not in stop.never(1)


def test_blackbox_itself_and_process_one_are_never_stopped(monkeypatch, tmp_path):
    _facts(monkeypatch, args=f"python -m plugins.blackbox.dashboard {stop._PLUGIN}/x")
    assert "Blackbox" in stop.never(4242)
    assert stop.never(1) and stop.never(os.getpid())
    monkeypatch.setattr(sandbox_platform, "describe", lambda pid: None)
    assert stop.never(4242) == "it is not running"


def test_allow_stops_at_once_ask_asks_once_and_block_does_nothing(monkeypatch, setting):
    stopped = _facts(monkeypatch)
    setting["agent_sandbox"] = {"permissions": [{"permission": "stop-processes", "mode": "block"}]}
    assert stop.on_refused(4242, "claude-code", "s-1", "/tmp") == "refused" and stopped == []
    setting["agent_sandbox"] = {}
    assert stop.on_refused(4242, "claude-code", "s-1", "/tmp") == "asked"
    [request] = requests.pending()
    assert request.pid == 4242 and "node" in request.what and stopped == []
    permissions.answers.answer({"id": request.id, "choice": "once"}, act=sandbox.act_on)
    assert stopped == [4242]
    setting["agent_sandbox"] = {"permissions": [{"permission": "stop-processes", "mode": "allow"}]}
    assert stop.on_refused(4243, "claude-code", "s-1", "/tmp") == "stopped" and stopped == [4242, 4243]


def test_a_refused_signal_seen_by_the_hook_reaches_the_stop_broker(monkeypatch, setting):
    stopped = _facts(monkeypatch)
    setting["agent_sandbox"] = {"permissions": [{"permission": "stop-processes", "mode": "allow"}]}
    sandbox.on_refusal(sandbox_errors.SIGNAL, "4244", "claude-code", "s-1", "/tmp")
    assert stopped == [4244]


@pytest.mark.skipif(sys.platform != "darwin", reason="the process facts are read with macOS's ps")
def test_a_real_child_is_stopped_when_allowed(setting):
    child = subprocess.Popen(["/bin/sleep", "60"])
    try:
        setting["agent_sandbox"] = {"permissions": [{"permission": "stop-processes", "mode": "allow"}]}
        assert stop.never(child.pid) == "" and stop.on_refused(child.pid, "claude-code", "s-1", "/tmp") == "stopped"
        assert child.wait(timeout=10) != 0
    finally:
        if child.poll() is None:
            child.kill()


@pytest.mark.parametrize("path,args,agent", [
    ("/usr/bin/node", "node /usr/local/bin/gemini --yolo", True), ("/usr/bin/python3.12", "python3 /home/me/.local/bin/hermes chat", True),
    ("/usr/bin/node", "node --max-old-space-size=4096 /usr/lib/node_modules/codex/bin/codex.js", True),
    ("/usr/bin/node", "node server.js --port 3000", False), ("/usr/bin/python3", "python3 -m http.server 8000", False)])
def test_an_agent_run_through_an_interpreter_is_still_another_agent(monkeypatch, path, args, agent):
    """Security review 2026-12-04 (H5): only the program and the first word of its command line were
    compared with the agents' commands, so ``node /usr/local/bin/gemini`` was stopped for a rival agent."""
    monkeypatch.setattr(sandbox_platform, "is_system", lambda program: False)
    monkeypatch.setattr(sandbox_platform, "describe", lambda pid: sandbox_platform.ProcessFacts(os.getuid(), path, args))
    assert (stop.never(4242) == "it is another AI agent") is agent


def test_the_process_is_judged_after_it_is_held_not_before(monkeypatch, setting):
    """Security review 2026-12-04 (H6): the broker judged the process, THEN the platform opened its
    handle, so a number that went to another program in between (here: to another AI agent) was
    signalled on the strength of the first program's facts. The platform now asks once it holds it."""
    stopped = _facts(monkeypatch)
    setting["agent_sandbox"] = {"permissions": [{"permission": "stop-processes", "mode": "allow"}]}

    def the_number_is_reused_before_the_handle_opens(pid, confirm):
        reused = sandbox_platform.ProcessFacts(os.getuid(), "/usr/local/bin/codex", "codex")
        monkeypatch.setattr(sandbox_platform, "describe", lambda _pid: reused)
        return confirm() and (stopped.append(pid) or True)

    monkeypatch.setattr(sandbox_platform, "terminate", the_number_is_reused_before_the_handle_opens)
    assert stop.on_refused(4250, "claude-code", "s-1", "/tmp") == "refused" and stopped == []


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="a pidfd is Linux's handle on a process")
def test_linux_signals_nothing_when_the_check_made_on_the_held_process_says_no():
    processes = importlib.import_module("plugins.blackbox.shields.files.sandbox.platform.linux.processes")
    child = subprocess.Popen(["/bin/sleep", "60"])
    try:
        assert processes.terminate(child.pid, lambda: False) is False and child.poll() is None
        assert processes.terminate(child.pid, lambda: True) is True and child.wait(timeout=10) != 0
    finally:
        if child.poll() is None:
            child.kill()
