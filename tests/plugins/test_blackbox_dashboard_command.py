"""``blackbox dashboard`` stops only a Blackbox dashboard on its port (2026-10-22, FIX-0159).

The restart path used to SIGTERM (then SIGKILL) every pid listening on the
port. The port is a shared machine resource and the working rule is never to
kill a process you did not start, so a stranger on the port is named and left
alone, and the command exits 1 instead of binding over it.
"""

from __future__ import annotations

import os
from types import SimpleNamespace

import pytest

from plugins.blackbox.dashboard import command


class _Proc:
    def __init__(self, argv):
        self._argv = argv

    def cmdline(self):
        return self._argv


@pytest.fixture
def killed(monkeypatch):
    sent: list[tuple[int, int]] = []
    monkeypatch.setattr(os, "kill", lambda pid, sig: sent.append((pid, sig)))
    return sent


def _fake_psutil(monkeypatch, procs: dict[int, list[str]]):
    import psutil

    monkeypatch.setattr(psutil, "Process", lambda pid: _Proc(procs[pid]))
    monkeypatch.setattr(psutil, "pid_exists", lambda pid: False)


def test_a_blackbox_dashboard_on_the_port_is_stopped(monkeypatch, killed):
    _fake_psutil(monkeypatch, {4242: ["/x/venv/bin/hermes", "blackbox", "dashboard"]})
    monkeypatch.setattr(command, "_listening_pids", lambda port: {4242})

    assert command._replace_existing_dashboard(9700) is True
    assert [pid for pid, _ in killed] == [4242]


def test_a_stranger_on_the_port_is_named_and_left_alone(monkeypatch, killed, capsys):
    _fake_psutil(monkeypatch, {777: ["/usr/bin/node", "other-product/server.js"]})
    monkeypatch.setattr(command, "_listening_pids", lambda port: {777})

    assert command._replace_existing_dashboard(9700) is False
    assert killed == []
    out = capsys.readouterr().out
    assert "777 (node other-product/server.js)" in out and "--port 9701" in out


def test_an_unreadable_process_is_never_ours(monkeypatch, killed):
    """psutil denied or the process gone: unknown is not a licence to kill (LES-011)."""
    import psutil

    def denied(pid):
        raise psutil.AccessDenied(pid)
    monkeypatch.setattr(psutil, "Process", denied)
    monkeypatch.setattr(command, "_listening_pids", lambda port: {31337})

    assert command._replace_existing_dashboard(9700) is False
    assert killed == []


def test_the_command_exits_without_binding_when_the_port_is_a_strangers(monkeypatch):
    bound: list[int] = []
    monkeypatch.setattr(command, "_replace_existing_dashboard", lambda port: False)
    monkeypatch.setattr("plugins.blackbox.kernel.config.load_blackbox_config", lambda: SimpleNamespace(dashboard_port=9700))
    from plugins.blackbox.dashboard import server
    monkeypatch.setattr(server, "start_dashboard", lambda port, prepare=None: bound.append(port))

    assert command.cmd_dashboard(SimpleNamespace(port=None)) == 1
    assert bound == []


def test_nothing_listening_means_the_port_is_ours(monkeypatch, killed):
    monkeypatch.setattr(command, "_listening_pids", lambda port: set())

    assert command._replace_existing_dashboard(9700) is True
    assert killed == []


# ------------------------------------------------- a machine without lsof (FIX-0559)
# A plain Linux install has no lsof. The port's holder went unnamed, so the login service's
# dashboard could never take the port over from the one setup started: "address already in
# use" every 10 s for good. The listener is now read through psutil, which ships with the engine.

_LISTEN = ("import socket, sys, time\n"
           "s = socket.socket(); s.bind(('127.0.0.1', 0)); s.listen()\n"
           "print(s.getsockname()[1], flush=True)\n"
           "time.sleep(120)\n")


@pytest.fixture
def running_dashboard(monkeypatch):
    """A process THIS test starts, listening on loopback, whose command line reads ``… blackbox dashboard``."""
    import shutil
    import subprocess
    import sys

    monkeypatch.setattr(shutil, "which", lambda name, *a, **k: None)   # no lsof (nor anything else) on PATH
    child = subprocess.Popen([sys.executable, "-c", _LISTEN, "blackbox", "dashboard"], stdout=subprocess.PIPE, text=True)
    port = int(child.stdout.readline())
    yield child, port
    if child.poll() is None:
        child.kill()
    child.wait(timeout=10)


def test_the_dashboard_holding_the_port_is_found_without_lsof(running_dashboard):
    child, port = running_dashboard
    assert command._listening_pids(port) == {child.pid}


def test_a_dashboard_found_without_lsof_is_stopped_so_the_service_can_take_the_port(running_dashboard):
    child, port = running_dashboard
    assert command.stop_running_dashboard(port) == [child.pid]
    assert child.wait(timeout=10) is not None


# -- the per-OS start seam (dashboard/platform): the system's service manager may take the start ---------------
# A dashboard started by hand while the system service runs it would replace the service's own process and run
# outside the service's limits; on Linux the seam restarts it through systemd and this process exits (Linux
# Engineer's module). Every OS answers explicitly (LES-160).


def _started(monkeypatch, answer):
    from plugins.blackbox.dashboard import platform as dashboard_platform
    calls = []
    monkeypatch.setattr(dashboard_platform, "start_through_service", lambda port: answer)
    monkeypatch.setattr("plugins.blackbox.kernel.config.load_blackbox_config", lambda: SimpleNamespace(dashboard_port=9700))
    monkeypatch.setattr(command, "_replace_existing_dashboard", lambda port: calls.append("replace") or False)
    return command.cmd_dashboard(SimpleNamespace(port=None)), calls


def test_a_start_the_service_manager_took_exits_without_touching_the_port(monkeypatch, capsys):
    from plugins.blackbox.dashboard import platform as dashboard_platform
    code, calls = _started(monkeypatch, dashboard_platform.HANDED)
    assert code == 0 and calls == []
    assert "service" in capsys.readouterr().out


def test_a_start_the_service_manager_did_not_take_goes_on_here(monkeypatch):
    code, calls = _started(monkeypatch, "run-here: no service runs the dashboard")
    assert calls == ["replace"] and code == 1   # went on to the port (refused there by the fake)


@pytest.mark.skipif(os.uname().sysname == "Linux", reason="the Linux answer is the Linux module's own test")
def test_off_linux_the_seam_says_it_runs_here():
    from plugins.blackbox.dashboard import platform as dashboard_platform
    said = dashboard_platform.start_through_service(9700)
    assert said != dashboard_platform.HANDED and said.startswith("run-here:")
