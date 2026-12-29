"""A running agent that started without its internet limit is named, on File Shield's card (the dashboard) and in
``blackbox status``, with what to do (shields/files/sandbox/platform ``internet_limits``, shields/files/status.py).

A running sandbox can not be tightened, so such an agent stays that way until it ends. One line in the terminal was the
only sign.

Contracts: the kernel is asked about the running process (never a saved note, LES-166), so an agent whose limit holds is
never named; an agent that ended is not named, nor is another program that got its process number; an answer that could
not be had is said, never read as "limited" (LES-159); an OS with no such start answers None (LES-160).
"""

from __future__ import annotations

import os
import socket
import subprocess
import sys

import pytest

from plugins.blackbox.kernel import config as config_mod
from plugins.blackbox.shields.files import mode as files_mode, sandbox, status as files_status
from plugins.blackbox.shields.files.sandbox import platform
from plugins.blackbox.shields.files.sandbox.permissions import egress_ports
from plugins.blackbox.shields.files.sandbox.platform.internet_limit import InternetLimits, RunningAgent
from tests.waiting import wait_until

REAL = pytest.mark.skipif(sys.platform != "darwin" or not os.access("/usr/bin/sandbox-exec", os.X_OK),
                          reason="a real Seatbelt sandbox needs macOS")
MODE = files_mode.build(enabled=True, sandboxed=("claude-code",))


@pytest.fixture
def start(tmp_path, monkeypatch):
    """``start(answering)``: Claude Code (a stand-in that waits) started by Blackbox's own launcher, its proxy port
    silent or held by a listener; everything is stopped at the end."""
    home = tmp_path.resolve()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("BLACKBOX_HOME", str(home / "bb"))
    monkeypatch.setattr(config_mod, "_blackbox_entry", dict)
    held = socket.socket()
    held.bind(("127.0.0.1", 0))   # never one of the real range: an installed helper answers on those
    monkeypatch.setattr(egress_ports, "FIRST_PORT", held.getsockname()[1])
    monkeypatch.setattr(egress_ports, "PORT_COUNT", 1)
    fake = home / "fakebin"
    fake.mkdir()
    (fake / "claude").write_text("#!/bin/sh\nexec /bin/cat\n", encoding="utf-8")
    (fake / "claude").chmod(0o755)
    running: list[subprocess.Popen] = []

    def run(answering: bool) -> subprocess.Popen:
        if answering:
            held.listen(8)
        sandbox.sync(MODE)
        env = {**os.environ, "PATH": f"{sandbox.launcher_dir()}:{fake}:/usr/bin:/bin"}
        env.pop("BLACKBOX_AGENT_SANDBOX", None)
        agent = subprocess.Popen(["claude"], stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                 env=env, cwd=str(home))
        running.append(agent)
        wait_until(lambda: _is_cat(agent.pid), what="the agent Blackbox's launcher started")
        return agent

    yield run
    held.close()
    for agent in running:
        agent.kill()
        agent.wait(timeout=30)


def _is_cat(pid: int) -> bool:
    import psutil
    try:
        return psutil.Process(pid).exe() == "/bin/cat"
    except (psutil.Error, OSError):
        return False


@REAL
def test_an_agent_started_while_the_proxy_was_silent_is_named_until_it_ends(start):
    agent = start(answering=False)
    assert platform.internet_limits() == InternetLimits((RunningAgent("claude-code", agent.pid),), False)
    rows = [row for section in files_status.build(MODE).sections for row in section.rows if row.state == "warn"]
    assert [(f"Claude Code (process {agent.pid})" in row.text, "start it again" in row.sub) for row in rows] == [(True, True)]
    agent.kill()
    agent.wait(timeout=30)
    assert platform.internet_limits() == InternetLimits((), False)


@REAL
def test_an_agent_whose_limit_holds_is_never_named(start):
    start(answering=True)
    assert platform.internet_limits() == InternetLimits((), False)


@REAL
def test_another_program_with_the_agents_old_number_is_not_named(start, tmp_path):
    agent = start(answering=False)
    other = subprocess.Popen(["/bin/cat"], stdin=subprocess.PIPE)
    try:
        for record in [*egress_ports.live_dir().iterdir(), *sandbox.started_dir().iterdir()]:
            record.write_text(record.read_text(encoding="utf-8").replace(str(agent.pid), str(other.pid)), encoding="utf-8")
        assert platform.internet_limits() == InternetLimits((), False)
    finally:
        other.kill()
        other.wait(timeout=30)


@REAL
def test_a_record_that_can_not_be_read_is_could_not_tell_and_said(start):
    start(answering=False)
    record = next(egress_ports.live_dir().iterdir())
    record.write_text("1\n" * egress_ports.MAX_LIVE_BYTES, encoding="utf-8")   # past what a record may hold
    assert platform.internet_limits().could_not_tell
    assert "could not check" in " ".join(row.text for section in files_status.build(MODE).sections for row in section.rows)


def test_status_in_the_terminal_says_it_and_the_card_has_nothing_to_say_without_one(monkeypatch, capsys):
    from plugins.blackbox import cli, shields
    monkeypatch.setattr(shields, "statuses", lambda: [files_status.build(MODE)])
    monkeypatch.setattr(platform, "internet_limits", lambda: InternetLimits((RunningAgent("codex", 77),), False))
    cli._print_shield_warnings()
    said = capsys.readouterr().out
    assert "!! File Shield: Codex" in said and "process 77" in said and "start it again" in said
    for nothing in (InternetLimits((), False), None):   # every limit holds; an OS with no such start
        monkeypatch.setattr(platform, "internet_limits", lambda answer=nothing: answer)
        cli._print_shield_warnings()
        assert "internet limit" not in capsys.readouterr().out
