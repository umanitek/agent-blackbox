"""Every out-of-memory kill inside Blackbox's DKG node is reported, never silent (BB-028).

Live round 6 (4 GB): the kernel killed the node's graph store mid-sync and nothing in Blackbox said
so. The node's cgroup counts every kill (``memory.events`` ``oom_kill``); the dashboard's beat reads
it, records a HIGH ``node_memory_killed`` event for each new kill and health raises an alarm for a
day. A count from a cgroup systemd made again starts at 0, so it is all new.
"""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from plugins.blackbox import sync
from plugins.blackbox.dashboard import pulse_driver
from plugins.blackbox.kernel import constants, memory_kills
from plugins.blackbox.kernel.health import operator_health
from plugins.blackbox.kernel.health.inputs import HealthInputs
from plugins.blackbox.sync import node_process, platform
from plugins.blackbox.sync.platform import linux, macos, unsupported

UNIT = "/sys/fs/cgroup/system.slice/blackbox-dkg.service"
#: The real beat, taken at import: tests/plugins/conftest.py stubs it for every test (KI-283).
REAL_BEAT = pulse_driver.beat_once
OTHER = "/sys/fs/cgroup/user.slice/user-1000.slice/user@1000.service/app.slice/blackbox-dkg.service"


def test_each_new_kill_is_counted_once(tmp_path):
    assert memory_kills.note(UNIT, 0, home=tmp_path) == 0
    assert memory_kills.note(UNIT, 2, home=tmp_path) == 2
    assert memory_kills.note(UNIT, 2, home=tmp_path) == 0, "a count already seen is not new"
    assert memory_kills.note(UNIT, 3, home=tmp_path) == 1


@pytest.mark.parametrize("cgroup, count", [(UNIT, 1), (OTHER, 1)])
def test_a_count_from_a_cgroup_made_again_is_all_new(tmp_path, cgroup, count):
    """A node restart that emptied the unit's cgroup makes it again at 0 (same path, lower count),
    and a unit that moved scope has another path: either way its whole count is new kills."""
    memory_kills.note(UNIT, 4, home=tmp_path, now=1_000.0)
    assert memory_kills.note(cgroup, count, home=tmp_path, now=2_000.0) == count
    assert memory_kills.reason(home=tmp_path, now=2_000.0).startswith("5 kills so far")


def test_health_raises_an_alarm_for_a_day_after_a_kill(tmp_path):
    memory_kills.note(UNIT, 1, home=tmp_path, now=10_000.0)
    why = memory_kills.reason(home=tmp_path, now=10_000.0 + 60)
    assert why.startswith("1 kill so far")
    items = operator_health(HealthInputs(node_reachable=True, ruleset_age_s=0, sync_interval_s=3600, rule_count=10,
                                         node_memory_killed=why))
    assert any("ran out of memory" in item.message and item.klass.value == "action" for item in items)
    assert memory_kills.reason(home=tmp_path, now=10_000.0 + memory_kills.REPORT_SECONDS + 1) == ""
    assert memory_kills.reason(home=tmp_path / "never") == ""


def _fake_linux(tmp_path, monkeypatch, membership: str, events: str | None) -> None:
    proc = tmp_path / "proc"
    (proc / "4242").mkdir(parents=True)
    (proc / "4242" / "cgroup").write_text(membership, encoding="utf-8")
    root = tmp_path / "cgroup"
    unit = root / "system.slice" / "blackbox-dkg.service"
    unit.mkdir(parents=True)
    if events is not None:
        (unit / "memory.events").write_text(events, encoding="utf-8")
    monkeypatch.setattr(linux, "PROC", proc)
    monkeypatch.setattr(linux, "CGROUP_ROOT", root)


def test_linux_reads_the_node_cgroups_kill_count(tmp_path, monkeypatch):
    _fake_linux(tmp_path, monkeypatch, "0::/system.slice/blackbox-dkg.service\n",
                "low 0\nhigh 12\nmax 3\noom 2\noom_kill 2\noom_group_kill 0\n")
    folder, count = linux.memory_kills(4242)
    assert count == 2 and folder.endswith("system.slice/blackbox-dkg.service")


@pytest.mark.parametrize("membership, events", [
    ("12:memory:/system.slice/blackbox-dkg.service\n", "oom_kill 2\n"),   # cgroup v1: no count to read
    ("0::/system.slice/blackbox-dkg.service\n", None),                    # no memory controller
    ("", "oom_kill 2\n"),                                                 # the process is gone
])
def test_linux_says_it_can_not_tell_rather_than_zero(tmp_path, monkeypatch, membership, events):
    _fake_linux(tmp_path, monkeypatch, membership, events)
    assert linux.memory_kills(4242) is None


def test_other_systems_say_they_can_not_tell():
    assert macos.memory_kills(4242) is None and unsupported.memory_kills(4242) is None


def test_the_check_reads_the_running_nodes_cgroup_and_keeps_the_count(tmp_path, monkeypatch):
    monkeypatch.setattr(constants, "blackbox_home", lambda: tmp_path)
    monkeypatch.setattr(node_process, "managed_daemon_pid", lambda cfg: 4242)
    counts = iter([(UNIT, 1), (UNIT, 1), (UNIT, 3)])
    monkeypatch.setattr(platform, "memory_kills", lambda pid: next(counts))
    assert [sync.memory_kill_check(SimpleNamespace()) for _ in range(3)] == [1, 0, 2]
    monkeypatch.setattr(node_process, "managed_daemon_pid", lambda cfg: None)
    assert sync.memory_kill_check(SimpleNamespace()) == 0, "no node running: nothing to read"


def test_the_dashboards_beat_records_a_high_event_for_each_new_kill(monkeypatch):
    from plugins.blackbox import audit, ruleset
    from plugins.blackbox.kernel import config

    events = []
    monkeypatch.setattr(config, "load_blackbox_config", lambda: SimpleNamespace())
    monkeypatch.setattr(sync, "disk_floor_check", lambda cfg: "")
    monkeypatch.setattr(ruleset, "pulse", lambda cfg: None)
    monkeypatch.setattr(audit, "record", lambda **kwargs: events.append(kwargs))
    monkeypatch.setattr(memory_kills, "reason", lambda home=None, now=None: "2 kills so far")
    killed = iter([2, 0])
    monkeypatch.setattr(sync, "memory_kill_check", lambda cfg: next(killed))
    monkeypatch.setattr(sync, "store_fallback_check", lambda cfg: "")

    REAL_BEAT()
    REAL_BEAT()

    assert events == [{"event": "node_memory_killed",
                       "detail": {"severity": "high", "kills": 2, "reason": "2 kills so far"}}]


def test_the_dashboards_beat_records_a_high_event_when_the_store_went_back_to_its_open_port(monkeypatch):
    """Review 2026-12-18: the Blazegraph move gave up and the old container serves on the old port."""
    from plugins.blackbox import audit, ruleset
    from plugins.blackbox.kernel import config

    events = []
    monkeypatch.setattr(config, "load_blackbox_config", lambda: SimpleNamespace())
    monkeypatch.setattr(sync, "disk_floor_check", lambda cfg: "")
    monkeypatch.setattr(sync, "memory_kill_check", lambda cfg: 0)
    monkeypatch.setattr(ruleset, "pulse", lambda cfg: None)
    monkeypatch.setattr(audit, "record", lambda **kwargs: events.append(kwargs))
    said = iter(["the container could not be started", ""])
    monkeypatch.setattr(sync, "store_fallback_check", lambda cfg: next(said))

    REAL_BEAT()
    REAL_BEAT()

    assert events == [{"event": "store_moved_back_to_open_port",
                       "detail": {"severity": "high", "reason": "the container could not be started"}}]
