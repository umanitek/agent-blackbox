"""A kill that takes the node's main process is reported too, not only one its store dies of (BB-044).

Live round 7 (Linux droplet, 3.9 GB, the node in its systemd user unit with OOMPolicy=continue): a
real memory-cgroup kill took the store, a node worker AND the node's main process. systemd stopped
the unit, removed its cgroup and made it again for the restart 17 s later, so the unit's
``memory.events`` ``oom_kill`` was 0 again before the dashboard's 20 s beat read it: no
``node_memory_killed`` event, no health alarm, though the kernel logged three kills and the parent
slice's ``memory.events`` still counted them. A kill that left the main process alive was reported
within 2 s, so the gap is only the costliest kill: the one that restarts the whole node.

The machine is stood in for by a /proc and a cgroup tree in a temp folder holding exactly what the
droplet showed before and after the kill. The contract is "a main-process kill between two beats is
counted"; where the count comes from (the parent slice, systemd's restart record, the kernel log) is
the owner's choice, and this stand-in may grow the file that choice reads. The choice made: the
parent slice's count, used only in the beat where the main process ended. Regression guard for
FIX-0848.
"""

from __future__ import annotations

from types import SimpleNamespace

from plugins.blackbox import sync
from plugins.blackbox.kernel import constants
from plugins.blackbox.sync import node_process
from plugins.blackbox.sync.platform import linux, macos, unsupported

SLICE = "user.slice/user-1000.slice/user@1000.service/app.slice"
UNIT = f"{SLICE}/blackbox-dkg.service"


def _machine(tmp_path, pid: int, unit_kills: int, slice_kills: int) -> None:
    proc = tmp_path / "proc" / str(pid)
    proc.mkdir(parents=True, exist_ok=True)
    (proc / "cgroup").write_text(f"0::/{UNIT}\n", encoding="utf-8")
    root = tmp_path / "cgroup"
    (root / UNIT).mkdir(parents=True, exist_ok=True)
    (root / UNIT / "memory.events").write_text(
        f"low 0\nhigh 137208\nmax 0\noom 0\noom_kill {unit_kills}\noom_group_kill 0\n", encoding="utf-8")
    (root / SLICE / "memory.events").write_text(
        f"low 0\nhigh 0\nmax 0\noom 0\noom_kill {slice_kills}\noom_group_kill 0\n", encoding="utf-8")


def _linux(tmp_path, monkeypatch):
    home = tmp_path / "blackbox"
    home.mkdir()
    monkeypatch.setattr(constants, "blackbox_home", lambda: home)
    monkeypatch.setattr(linux, "PROC", tmp_path / "proc")
    monkeypatch.setattr(linux, "CGROUP_ROOT", tmp_path / "cgroup")
    # the suite also runs on macOS: these tests are about the Linux reader behind the contract
    monkeypatch.setattr(sync.platform, "memory_kills", linux.memory_kills)
    monkeypatch.setattr(sync.platform, "cgroup_kills", linux.cgroup_kills)


def _running(monkeypatch, pid):
    monkeypatch.setattr(node_process, "managed_daemon_pid", lambda cfg: pid)
    return sync.memory_kill_check(SimpleNamespace())


def test_a_kill_that_restarted_the_whole_node_is_counted(tmp_path, monkeypatch):
    _linux(tmp_path, monkeypatch)

    _machine(tmp_path, 5331, unit_kills=0, slice_kills=0)            # the beat before: syncing, no kill
    monkeypatch.setattr(node_process, "managed_daemon_pid", lambda cfg: 5331)
    assert sync.memory_kill_check(SimpleNamespace()) == 0

    # the kernel kills the store, a worker and the main process; systemd re-creates the unit's cgroup
    _machine(tmp_path, 11187, unit_kills=0, slice_kills=3)
    monkeypatch.setattr(node_process, "managed_daemon_pid", lambda cfg: 11187)
    assert sync.memory_kill_check(SimpleNamespace()) > 0, "the kill that restarted the node went unreported"


def test_the_kill_is_counted_while_the_node_is_not_back_yet_and_only_once(tmp_path, monkeypatch):
    _linux(tmp_path, monkeypatch)
    _machine(tmp_path, 5331, unit_kills=0, slice_kills=0)
    assert _running(monkeypatch, 5331) == 0

    _machine(tmp_path, 5331, unit_kills=0, slice_kills=3)     # killed; systemd has not started it again
    assert _running(monkeypatch, None) == 3
    assert _running(monkeypatch, None) == 0
    _machine(tmp_path, 11187, unit_kills=0, slice_kills=3)
    assert _running(monkeypatch, 11187) == 0, "the same kills were reported twice"


def test_another_programs_kill_is_not_the_nodes(tmp_path, monkeypatch):
    """The slice counts every program in it: its count is the node's only when the node's main
    process ended in the same beat — not while the node runs on, and not while it stays stopped."""
    _linux(tmp_path, monkeypatch)
    _machine(tmp_path, 5331, unit_kills=0, slice_kills=0)
    assert _running(monkeypatch, 5331) == 0
    _machine(tmp_path, 5331, unit_kills=0, slice_kills=2)     # a browser tab, say; the node runs on
    assert _running(monkeypatch, 5331) == 0

    assert _running(monkeypatch, None) == 0                   # the person stops the node: no kill
    _machine(tmp_path, 5331, unit_kills=0, slice_kills=6)     # others are killed while it is stopped
    assert _running(monkeypatch, None) == 0
    _machine(tmp_path, 20001, unit_kills=0, slice_kills=6)
    assert _running(monkeypatch, 20001) == 0, "kills while the node was stopped were counted as its own"


def test_a_restart_and_a_reboot_without_a_kill_report_nothing(tmp_path, monkeypatch):
    _linux(tmp_path, monkeypatch)
    _machine(tmp_path, 5331, unit_kills=0, slice_kills=4)
    assert _running(monkeypatch, 5331) == 0
    _machine(tmp_path, 7000, unit_kills=0, slice_kills=4)     # an update restarts the node
    assert _running(monkeypatch, 7000) == 0
    _machine(tmp_path, 812, unit_kills=0, slice_kills=0)      # a reboot: every count starts again
    assert _running(monkeypatch, 812) == 0


def test_a_store_kill_and_then_a_main_process_kill_are_each_counted_once(tmp_path, monkeypatch):
    _linux(tmp_path, monkeypatch)
    _machine(tmp_path, 5331, unit_kills=0, slice_kills=0)
    assert _running(monkeypatch, 5331) == 0
    _machine(tmp_path, 5331, unit_kills=1, slice_kills=1)     # the store alone: the unit's own count
    assert _running(monkeypatch, 5331) == 1
    _machine(tmp_path, 11187, unit_kills=0, slice_kills=3)    # then the main process and a worker
    assert _running(monkeypatch, 11187) == 2


def test_only_cgroup_folders_are_read_and_other_systems_can_not_tell(tmp_path, monkeypatch):
    _linux(tmp_path, monkeypatch)
    outside = tmp_path / "elsewhere"
    outside.mkdir()
    (outside / "memory.events").write_text("oom_kill 9\n", encoding="utf-8")
    assert linux.cgroup_kills(str(outside)) is None
    assert linux.cgroup_kills(str(tmp_path / "cgroup" / ".." / "elsewhere")) is None
    assert macos.cgroup_kills("/sys/fs/cgroup/system.slice") is None
    assert unsupported.cgroup_kills("/sys/fs/cgroup/system.slice") is None
