"""The macOS launchd jobs an agent's command waits on run at an ordinary program's priority (BB-223).

launchd runs a job whose plist names no ``ProcessType`` below ordinary programs (priority 20, not 31).
With every CPU busy the dashboard's engine got almost no time, and each checked command waited about
10 s. ``Interactive`` is launchd's name for "the same limits as an app: none". The plists here are
written by the REAL installer functions against stub tools; nothing on the machine is loaded. The root
helper writes its own plist, and its own test covers it (helper ``platform/macos/install.rs``).
"""

from __future__ import annotations

import plistlib
from pathlib import Path

import pytest

from tests.plugins import test_blackbox_install_read_front_macos as read_front
from tests.plugins.test_blackbox_installer_boot import _register_boot_service
from tests.plugins.test_blackbox_installer_dashboard_supervisor import Machine

setup = read_front.setup   # the read front's own sandboxed install

DASHBOARD = "ai.umanitek.blackbox-dashboard"
NODE = "ai.umanitek.blackbox-dkg"

pytestmark = pytest.mark.live_system_guard_bypass   # stub launchctl in a temp HOME, as the files these come from


def _plist(home: Path, label: str) -> Path:
    return home / "Library" / "LaunchAgents" / f"{label}.plist"


def _job(home: Path, label: str) -> dict:
    return plistlib.loads(_plist(home, label).read_bytes())


def _as_the_release_before_wrote_it(home: Path, label: str) -> None:
    """The same plist without the key: what an existing install holds when it updates."""
    job = _job(home, label)
    job.pop("ProcessType", None)
    _plist(home, label).write_bytes(plistlib.dumps(job))


def test_a_fresh_install_runs_the_dashboard_at_an_ordinary_priority(tmp_path):
    machine = Machine(tmp_path, system="Darwin")
    result = machine.run("register_dashboard_service")
    assert result.returncode == 0, result.stderr
    assert _job(tmp_path, DASHBOARD)["ProcessType"] == "Interactive"


def test_an_update_gives_an_existing_dashboard_the_priority_and_reloads_it(tmp_path):
    """A running job keeps the priority it was loaded with, so the new plist must be loaded again."""
    machine = Machine(tmp_path, system="Darwin", loaded=True)
    machine.run("register_dashboard_service")
    _as_the_release_before_wrote_it(tmp_path, DASHBOARD)
    machine.calls.unlink()

    result = machine.run("register_dashboard_service")

    assert result.returncode == 0, result.stderr
    assert _job(tmp_path, DASHBOARD)["ProcessType"] == "Interactive"
    verbs = [call.split()[1] for call in machine.recorded()]
    assert "bootout" in verbs and "bootstrap" in verbs[verbs.index("bootout"):], verbs


def test_the_node_whose_store_answers_lookups_has_it_on_install_and_on_update(tmp_path):
    calls = tmp_path / "calls"
    launchctl = f'echo "$1" >> "{calls}"; exit 0'
    _register_boot_service(tmp_path, "Darwin", launchctl=launchctl)
    assert _job(tmp_path, NODE)["ProcessType"] == "Interactive"

    _as_the_release_before_wrote_it(tmp_path, NODE)
    calls.unlink()
    _register_boot_service(tmp_path, "Darwin", launchctl=launchctl)

    assert _job(tmp_path, NODE)["ProcessType"] == "Interactive"
    assert "bootstrap" in calls.read_text(encoding="utf-8").split()


def test_the_read_front_lookups_pass_through_has_it_on_install_and_on_update(setup):
    port = read_front._free_port()
    server = read_front._front(setup["dkg"], port, proves=True)
    try:
        read_front._run(setup, port)
        assert _job(setup["home"], read_front.LABEL)["ProcessType"] == "Interactive"

        _as_the_release_before_wrote_it(setup["home"], read_front.LABEL)
        setup["calls"].unlink()
        read_front._run(setup, port)
    finally:
        server.shutdown()
        server.server_close()

    assert _job(setup["home"], read_front.LABEL)["ProcessType"] == "Interactive"
    assert "bootstrap" in setup["calls"].read_text(encoding="utf-8")
