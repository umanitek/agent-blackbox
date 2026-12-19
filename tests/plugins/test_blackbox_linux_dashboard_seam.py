"""`blackbox dashboard` run by hand while its systemd unit is active hands the start to systemd (Linux).

Review note on BB-LINUX-093 (pre-existing): a dashboard started by hand while the unit ran replaced
the unit's own process (``command._replace_existing_dashboard``), then systemd restarted the unit onto
a held port. The engine lead's seam (``dashboard.platform``) asks each OS whether its service manager
takes the start; on Linux, when the dashboard's unit is active and this process is not the unit's own
(no ``INVOCATION_ID``), it is restarted through systemd and the command exits without touching the
port. Everything else runs here, with why (LES-160). systemctl is faked: nothing is started.
"""

from __future__ import annotations

import subprocess

import pytest

from plugins.blackbox.dashboard import platform as dashboard_platform
from plugins.blackbox.dashboard.platform import linux

PORT = 9700


@pytest.fixture
def systemctl(monkeypatch):
    """A fake systemctl: *active* names the scope whose unit is active ("user", "system" or None)."""
    state = {"active": None, "restart_fails": False, "calls": []}

    def run(args, **_kwargs):
        state["calls"].append(list(args))
        scope = "user" if "--user" in args else "system"
        if "is-active" in args:
            return subprocess.CompletedProcess(args, 0 if state["active"] == scope else 3, stdout="", stderr="")
        if "restart" in args:
            return subprocess.CompletedProcess(args, 1 if state["restart_fails"] else 0, stdout="", stderr="denied")
        return subprocess.CompletedProcess(args, 0, stdout="", stderr="")

    monkeypatch.setattr(linux.subprocess, "run", run)
    monkeypatch.setattr(linux.shutil, "which", lambda name: f"/usr/bin/{name}")
    monkeypatch.delenv("INVOCATION_ID", raising=False)
    monkeypatch.setattr(linux, "_configured_port", lambda: PORT)
    from plugins.blackbox.dashboard import command   # nothing on the port unless a test says so (never this machine's own)
    monkeypatch.setattr(command, "_listening_pids", lambda port: set())
    return state


@pytest.mark.parametrize("scope", ["user", "system"])
def test_an_active_unit_takes_the_start_and_the_command_exits(systemctl, scope):
    systemctl["active"] = scope
    assert linux.start_through_service(PORT) == dashboard_platform.HANDED
    restart = [call for call in systemctl["calls"] if "restart" in call]
    assert restart and ("--user" in restart[0]) == (scope == "user") and "blackbox-dashboard" in restart[0]


def test_with_no_active_unit_it_runs_here(systemctl):
    said = linux.start_through_service(PORT)
    assert said.startswith("run-here:") and not any("restart" in call for call in systemctl["calls"])


def test_the_units_own_process_runs_here(systemctl, monkeypatch):
    systemctl["active"] = "user"
    monkeypatch.setenv("INVOCATION_ID", "0123456789abcdef")
    assert linux.start_through_service(PORT).startswith("run-here:")
    assert systemctl["calls"] == [], "the unit's own start asks systemd nothing"


def test_another_port_is_another_dashboard_and_runs_here(systemctl):
    systemctl["active"] = "user"
    assert linux.start_through_service(PORT + 1).startswith("run-here:")


def test_a_restart_systemd_refuses_runs_here_with_why(systemctl):
    systemctl["active"] = "system"
    systemctl["restart_fails"] = True
    said = linux.start_through_service(PORT)
    assert said.startswith("run-here:") and "restart" in said


def test_a_stranger_on_the_port_is_never_handed_over(systemctl, monkeypatch):
    """Review FIX FIRST on cedde3f9b3: with another program holding the dashboard's port, the person
    was told the dashboard started while the stranger served the page. The command's own port check
    runs first: a stranger means run here, where the command names it and refuses."""
    from plugins.blackbox.dashboard import command
    systemctl["active"] = "user"
    monkeypatch.setattr(command, "_listening_pids", lambda port: {4242})
    monkeypatch.setattr(command, "_is_blackbox_dashboard", lambda pid: False)
    said = linux.start_through_service(PORT)
    assert said.startswith("run-here:") and "4242" in said
    assert not any("restart" in call for call in systemctl["calls"])


def test_our_own_dashboard_on_the_port_is_handed_over(systemctl, monkeypatch):
    from plugins.blackbox.dashboard import command
    systemctl["active"] = "user"
    monkeypatch.setattr(command, "_listening_pids", lambda port: {77})
    monkeypatch.setattr(command, "_is_blackbox_dashboard", lambda pid: True)
    assert linux.start_through_service(PORT) == dashboard_platform.HANDED
