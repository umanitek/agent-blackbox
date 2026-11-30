"""A kill by name reaches Blackbox's processes by every name the system matches (FIX-0576).

``killall python3``, ``killall node`` and ``pkill -x python3`` were not refused by the hooks while
they would stop Blackbox's dashboard and node (only the agent sandbox held them):
- a venv's interpreter is ``python3`` to the kernel (what ``killall`` / ``pkill`` match), but psutil
  names it ``python3.14``, and the program name read back from the joined command line was cut at
  the first space of an install path such as ``/Applications/Some App.app/...``;
- only the node daemon's own pid was listed, not the ``node`` helpers it starts.
These tests start real processes and read them with the real ``own_processes.running``.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

from plugins.blackbox.detection.paths import guard_commands
from plugins.blackbox.kernel import own_processes
from tests.waiting import wait_until

HOLD = "import sys, time; time.sleep(60)"


@pytest.fixture
def fresh(monkeypatch, tmp_path):
    monkeypatch.setenv("BLACKBOX_DKG_HOME", str(tmp_path / "dkg"))
    monkeypatch.setattr(own_processes, "_kept", (0.0, ()))   # read now, not a kept answer
    started = []
    yield started
    for process in started:
        process.kill()
        process.wait(timeout=10)


def _program(folder: Path, name: str) -> Path:
    folder.mkdir(parents=True, exist_ok=True)
    (folder / name).symlink_to(sys.executable)
    return folder / name


def _ours(pid: int) -> own_processes.OwnProcess:
    wait_until(lambda: any(p.pid == pid for p in own_processes._read()), what="the process listed as Blackbox's")
    return next(p for p in own_processes._read() if p.pid == pid)


@pytest.mark.parametrize("command", ["killall python3", "killall -9 python3", "pkill -x python3", "pkill -9 -x python3"])
def test_the_dashboard_installed_under_a_path_with_a_space_is_reached_by_python3(tmp_path, fresh, command):
    python = _program(tmp_path / "Some App.app" / "Contents" / "engine" / "bin", "python3")
    dashboard = subprocess.Popen([str(python), "-c", HOLD, "hermes", "blackbox", "dashboard"])
    fresh.append(dashboard)
    ours = _ours(dashboard.pid)
    assert guard_commands.signals_own(command, (ours,))
    assert not guard_commands.signals_own("killall python2", (ours,))


def test_the_node_daemons_helpers_are_blackboxs_own(tmp_path, fresh):
    node = _program(tmp_path / "bin", "node")
    spawn_helper = f"import subprocess, time; subprocess.Popen([{str(node)!r}, '-c', {HOLD!r}]); time.sleep(60)"
    daemon = subprocess.Popen([str(node), "-c", spawn_helper, "dkg", "start"])
    fresh.append(daemon)
    (tmp_path / "dkg").mkdir()
    (tmp_path / "dkg" / "daemon.pid").write_text(str(daemon.pid), encoding="utf-8")
    import psutil
    wait_until(lambda: psutil.Process(daemon.pid).children(), what="the daemon's helper")
    helper = psutil.Process(daemon.pid).children()[0].pid
    try:
        listed = {p.pid for p in own_processes._read()}
        assert {daemon.pid, helper} <= listed
        assert guard_commands.signals_own("killall node", [p for p in own_processes._read() if p.pid == helper])
    finally:
        psutil.Process(helper).kill()


def test_the_node_is_found_where_the_config_records_its_home(tmp_path, monkeypatch):
    """FIX-0595: on a real install `killall node` stayed allowed — the node's home is recorded in the
    config (``dkg_home``), and the list looked for its pid file in the fallback folder instead."""
    from plugins.blackbox.kernel import config, yaml_files
    monkeypatch.delenv("BLACKBOX_DKG_HOME", raising=False)
    monkeypatch.setenv("HERMES_HOME", str(tmp_path / "hermes"))
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "hermes" / "blackbox"))
    node_home = tmp_path / "install" / ".dkg"
    node_home.mkdir(parents=True)
    yaml_files.dump_yaml(tmp_path / "hermes" / "config.yaml", {"plugins": {"entries": {"blackbox": {"dkg_home": str(node_home)}}}})
    config_entry = config.dkg_home()
    assert config_entry == node_home
    node = _program(tmp_path / "bin", "node")
    daemon = subprocess.Popen([str(node), "-c", HOLD, "dkg", "start"])
    try:
        (node_home / "daemon.pid").write_text(str(daemon.pid), encoding="utf-8")
        wait_until(lambda: any(p.pid == daemon.pid for p in own_processes._read()), what="the node listed")
        assert guard_commands.signals_own("killall node", [p for p in own_processes._read() if p.pid == daemon.pid])
    finally:
        daemon.kill()
        daemon.wait(timeout=10)
