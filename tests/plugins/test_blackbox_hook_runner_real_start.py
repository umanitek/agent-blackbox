"""BB-074 (M4 on a fresh SIP-on Mac VM, land 7d5311fe78): REAL Claude Code hook events were refused as
"not its hook runner; not recorded", so Blackbox was blind to a genuine agent on a fresh install.

Two contracts:
1. The hook command exactly as Blackbox installs it — ``/bin/sh -c '<launcher> <runner.py> <agent> <event> <url>'``,
   the launcher a ``/bin/sh`` script that runs a recorded interpreter with ``-I -S`` — run as REAL processes
   holding a REAL connection, is proven to be the runner (conditions 1-3 of ``observe/sender.py``). Reproduced
   green on a developer Mac (2026-12-14), so this guards the shape; the VM's difference is named by (2).
2. An event the check does not believe says WHICH condition failed, with the facts behind it (an interpreter
   not in the record, the kernel's program not argv[0], a binary that no longer hashes as recorded, the script
   not the installed runner, a parent that is not the one named, no agent among the parents), in the log line
   and the per-agent count file — so a re-run on the VM names the cause instead of "not its hook runner".
"""

from __future__ import annotations

import json
import socket
import subprocess
import sys

import pytest

psutil = pytest.importorskip("psutil")

from plugins.blackbox import agent_hooks
from plugins.blackbox.agent_hooks.observe import sender
from plugins.blackbox.agent_hooks.protect import unverified
from plugins.blackbox.dashboard.command import record_dashboard
from plugins.blackbox.kernel.agent_hosts import runner_record


@pytest.fixture
def installed(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("HERMES_HOME", str(tmp_path / ".hermes"))
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / ".blackbox"))
    agent_hooks._write_judge_here()
    return agent_hooks.launcher.write(), agent_hooks.install_runner()


@pytest.mark.skipif(sys.platform == "win32", reason="the hook command is a /bin/sh line on macOS and Linux")
def test_the_installed_hook_command_run_as_real_processes_is_the_runner(installed):
    launcher, runner = installed
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    server.settimeout(20)
    port = server.getsockname()[1]
    record_dashboard(port)   # WHY: where the OS can say who holds the port (Linux), the hook asks only the recorded dashboard (DEC-176)
    shell = subprocess.Popen(["/bin/sh", "-c", f"{launcher} {runner} claude-code PreToolUse http://127.0.0.1:{port}"],
                             stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        shell.stdin.write(json.dumps({"tool_name": "Bash", "tool_input": {"command": "ls"}, "session_id": "s"}).encode())
        shell.stdin.close()
        connection, (_, client_port) = server.accept()
        family = [psutil.Process(shell.pid), *psutil.Process(shell.pid).children(recursive=True)]
        holder = next(each for each in family if any(c.laddr and c.laddr.port == client_port for c in each.net_connections(kind="tcp")))
        said = sender.why_not_runner(sender.Sender(client_port, port), holder.pid, holder.ppid())
        assert said == "", said
        connection.close()
    finally:
        shell.wait(20)
        server.close()


def test_an_interpreter_not_in_the_record_is_named(installed, tmp_path):
    said = sender.runner_problem(["/usr/bin/python3", "-I", "-S", str(sender.runner_path())], "/usr/bin/python3",
                                 frozenset({"/opt/py/bin/python3.14"}))
    assert "/usr/bin/python3" in said and "recorded" in said


def test_a_program_that_is_not_argv0_is_named(installed):
    said = sender.runner_problem(["/opt/py/bin/python3.14", "-I", "-S", str(sender.runner_path())],
                                 "/opt/py/Resources/Python.app/Contents/MacOS/Python", frozenset({"/opt/py/bin/python3.14"}))
    assert "Python.app" in said


def test_a_script_that_is_not_the_installed_runner_is_named(installed, tmp_path):
    python = sys.executable
    said = sender.runner_problem([python, "-I", "-S", str(tmp_path / "elsewhere" / "agent-hooks" / "runner.py")], python,
                                 frozenset({python}), {python: runner_record.digest(python)})
    assert "runner" in said


def test_the_reason_reaches_the_log_and_the_count(installed, caplog):
    unverified._count("claude-code", "argv[0] /usr/bin/python3 is not a recorded interpreter")
    assert unverified.counts()["claude-code"]["reason"].startswith("argv[0] /usr/bin/python3")
    assert "argv[0] /usr/bin/python3" in caplog.text
