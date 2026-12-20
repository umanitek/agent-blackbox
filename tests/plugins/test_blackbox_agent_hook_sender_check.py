"""Who sent a hook event is read from the kernel, not from the event (DEC-144; scorecard M-A7, gap G2.2).

``observe.sent_by_runner`` is what lets ``POST /api/agent-hooks/event`` record an event: the
process holding the connection must be the installed hook runner, its parent the process the
event names, and that agent's program among its parents. These tests run REAL processes over a
REAL loopback connection: a Python script named ``claude`` (Claude Code, as the observer
classifies it) starts a sender at the installed runner's path, which connects and says its pids.
The "agent" is proven only when its program lies where an agent can not plant one — here Claude
Code's native install folder, which self-protection guards (review of DEC-144's build: a script
named ``claude`` in any folder was taken for Claude Code).
The forged-sender contract on the route itself is ``test_blackbox_agent_hook_events_sender.py``.
"""

from __future__ import annotations

import hashlib
import json
import os
import socket
import subprocess
from pathlib import Path
import sys

import pytest

from plugins.blackbox.agent_hooks.observe import Sender, sent_by_runner
from plugins.blackbox.agent_hooks.protect.identity import identity

#: The sender: connects to the port it is given, says "<its pid> <its parent's pid>", then waits
#: for the test to close the connection (so the connection is open while it is checked).
SENDER = """import os, socket, sys
connection = socket.create_connection(("127.0.0.1", int(sys.argv[1])))
connection.sendall(f"{os.getpid()} {os.getppid()}\\n".encode())
connection.recv(1)
"""
#: An agent none of these processes is. WHY not Claude Code here: the test process's own parents
#: can be a real agent (tests run inside Claude Code and Codex sessions), and a runner whose
#: parents include the agent the event names is, rightly, that agent's.
OTHER_AGENT = "cursor"
#: The "agent": runs the sender it is given and waits for it, as an agent waits for its hook.
AGENT = """import os, subprocess, sys
subprocess.run([os.path.realpath(sys.executable), "-I", "-S", *sys.argv[1:]], check=False)   # as the hook launcher starts it
"""


#: Claude Code's native install, relative to the home (``kernel.agent_hosts.installs.NATIVE_INSTALLS``).
INSTALLED_CLAUDE = Path(".local/share/claude/versions/9.9.9/claude")


@pytest.fixture
def home(tmp_path, monkeypatch):
    home = tmp_path.resolve()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("HERMES_HOME", str(home / ".hermes"))
    monkeypatch.setenv("BLACKBOX_HOME", str(home / "blackbox"))
    runner = home / "blackbox" / "agent-hooks" / "runner.py"
    runner.parent.mkdir(parents=True)
    runner.write_text(SENDER, encoding="utf-8")
    # The base interpreter the launcher was written with (agent_hooks._write_judge_here): the only one believed.
    base = os.path.realpath(sys.executable)
    runner.with_name("judge-here.json").write_text(json.dumps({"interpreters": [base], "interpreter_hashes": {
        base: hashlib.sha256(Path(base).read_bytes()).hexdigest()}}), encoding="utf-8")
    for program in (home / "bin" / "claude", home / INSTALLED_CLAUDE):   # a planted one, and the installed one
        program.parent.mkdir(parents=True)
        program.write_text(AGENT, encoding="utf-8")
    return home


def _sent(*launch: str, shell: str = ""):
    """Start *launch* with Python (with the listening port appended) — or the *shell* line, ``{port}``
    filled in — accept its connection and return ``(Sender as the dashboard sees it, the sender's pid,
    its parent's pid, the connection, process)``."""
    server = socket.create_server(("127.0.0.1", 0))
    server.settimeout(20)
    port = str(server.getsockname()[1])
    argv = ["/bin/bash", "-c", shell.replace("{port}", port)] if shell else [sys.executable, *launch, port]
    process = subprocess.Popen(argv)
    connection, address = server.accept()
    connection.settimeout(20)
    runner_pid, parent_pid = (int(word) for word in connection.makefile().readline().split())
    sender = Sender(sender_port=address[1], dashboard_port=server.getsockname()[1])
    server.close()
    return sender, runner_pid, parent_pid, connection, process


def _done(connection, process) -> None:
    connection.close()
    process.wait(timeout=20)


def test_the_agents_own_runner_is_proven(home):
    sender, runner_pid, parent_pid, connection, process = _sent(str(home / INSTALLED_CLAUDE), str(home / "blackbox" / "agent-hooks" / "runner.py"))
    try:
        assert sent_by_runner(sender, runner_pid, parent_pid, "claude-code")
        assert not sent_by_runner(sender, runner_pid, parent_pid, OTHER_AGENT)   # not the agent the event names
    finally:
        _done(connection, process)


def test_a_program_named_like_the_agent_outside_its_install_is_not(home):
    """``python3 /tmp/x/claude`` starting the installed runner (the reviewer's probe)."""
    sender, runner_pid, parent_pid, connection, process = _sent(str(home / "bin" / "claude"), str(home / "blackbox" / "agent-hooks" / "runner.py"))
    try:
        assert not sent_by_runner(sender, runner_pid, parent_pid, "claude-code")
    finally:
        _done(connection, process)


def test_a_system_program_renamed_as_the_agent_is_not(home):
    """``exec -a claude /bin/bash -c '<runner>; true'`` (the reviewer's second probe): the command line
    says claude, the kernel says /bin/bash, a system program that is not Claude Code's install."""
    runner = home / "blackbox" / "agent-hooks" / "runner.py"
    sender, runner_pid, parent_pid, connection, process = _sent(shell=f"exec -a claude /bin/bash -c '{sys.executable} {runner} {{port}}; true'")
    try:
        assert not sent_by_runner(sender, runner_pid, parent_pid, "claude-code")
    finally:
        _done(connection, process)


def test_a_program_that_is_not_the_installed_runner_is_not(home):
    elsewhere = home / "runner.py"
    elsewhere.write_text(SENDER, encoding="utf-8")
    sender, runner_pid, parent_pid, connection, process = _sent(str(home / INSTALLED_CLAUDE), str(elsewhere))
    try:
        assert not sent_by_runner(sender, runner_pid, parent_pid, "claude-code")
    finally:
        _done(connection, process)


def test_the_runner_started_by_a_program_that_is_not_the_agent_is_not(home):
    sender, runner_pid, parent_pid, connection, process = _sent(str(home / "blackbox" / "agent-hooks" / "runner.py"))
    try:
        assert not sent_by_runner(sender, runner_pid, parent_pid, OTHER_AGENT)
    finally:
        _done(connection, process)


def test_a_pid_that_does_not_hold_the_connection_is_not(home):
    sender, runner_pid, parent_pid, connection, process = _sent(str(home / INSTALLED_CLAUDE), str(home / "blackbox" / "agent-hooks" / "runner.py"))
    try:
        assert not sent_by_runner(Sender(sender.sender_port + 1, sender.dashboard_port), runner_pid, parent_pid, "claude-code")
        assert not sent_by_runner(sender, parent_pid, parent_pid, "claude-code")   # the agent itself holds no such connection
        assert not sent_by_runner(Sender(0, sender.dashboard_port), runner_pid, parent_pid, "claude-code")
    finally:
        _done(connection, process)


def test_the_runner_says_which_process_it_is():
    """The runner's identity carries its own pid, which the check above starts from."""
    body = identity("claude-code", {}, lambda payload, *keys: next((payload[key] for key in keys if key in payload), None))
    assert body["runner_pid"] == os.getpid() and body["pid"] == os.getppid()



def test_the_platforms_one_connection_lookup_decides_before_psutil(monkeypatch):
    """BB-058: on Linux one kernel lookup answers (platform.holds_connection); psutil's whole-table
    read is asked only when that lookup could not tell (None)."""
    from plugins.blackbox.agent_hooks.observe import platform, sender as sender_module

    class _Runner:
        pid = 4242

        def net_connections(self, kind):
            raise AssertionError("psutil read the whole TCP table although the platform answered")

    asked = []
    monkeypatch.setattr(platform, "holds_connection", lambda pid, sport, dport: asked.append((pid, sport, dport)) or True)
    assert sender_module._holds(_Runner(), Sender(51234, 9700)) and asked == [(4242, 51234, 9700)]
    monkeypatch.setattr(platform, "holds_connection", lambda pid, sport, dport: False)
    assert not sender_module._holds(_Runner(), Sender(51234, 9700))


def test_psutil_decides_when_the_platform_could_not_tell(monkeypatch):
    from plugins.blackbox.agent_hooks.observe import platform, sender as sender_module

    class _Address:
        def __init__(self, port):
            self.port = port

    class _Connection:
        laddr, raddr = _Address(51234), _Address(9700)

    class _Runner:
        pid = 4242

        def net_connections(self, kind):
            return [_Connection()]

    monkeypatch.setattr(platform, "holds_connection", lambda pid, sport, dport: None)
    assert sender_module._holds(_Runner(), Sender(51234, 9700))
